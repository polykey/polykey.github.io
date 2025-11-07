import { privKeyToPubKey } from "../lib-multisig/utils.mjs";
import { assertNever } from "../utils/assertNever.mjs";
import {
  compressionAlgoIdToName,
  hashIdToName,
  oids,
  packetTypeIdToName,
  packetTypeNameToId,
  pubkeyAlgoIdToName,
  signatureSubPacketTypeIdToName,
  sigTypeIdToName,
  symmetricIdToName,
} from "./names.mjs";
import { areBufsEqual, readMpiData, readOid } from "./utils.mjs";
import { x25519secretToPublicKey } from "../lib-ed25519/x25519.mjs";
import { getSecretKeysFromEd25519Secret } from "../lib-ed25519/utils.mjs";

/**
 * @typedef {ReturnType<typeof parsePackets>} ParsedPackets
 */

/**
 * @typedef {ReturnType<typeof parsePackets>[number]['parsedPacket']} ParsedPacket
 */

/**
 * @typedef {ParsedPacket['type']} PacketType
 */

/**
 * @template {PacketType} T
 * @typedef {Extract<ParsedPacket, { type: T }>} PacketOfType
 */

/**
 *
 * @param {Uint8Array<ArrayBuffer>} buf
 * @returns {readonly [Uint8Array<ArrayBuffer>, Uint8Array<ArrayBuffer>]}
 */
function readPacketNewFormatWithLength(buf) {
  let length = 0;
  let headerLength = 0;
  const firstLengthOctet = buf[0];
  if (firstLengthOctet < 192) {
    length = firstLengthOctet;
    headerLength += 1;
  } else if (firstLengthOctet >= 192 && firstLengthOctet <= 223) {
    if (buf.length < 3) {
      throw new Error("Buffer too short to read packet length");
    }
    const secondLengthOctet = buf[1];
    length = ((firstLengthOctet - 192) << 8) + secondLengthOctet + 192;
    headerLength += 2;
  } else if (firstLengthOctet >= 224 && firstLengthOctet < 255) {
    const partialBodyLen = 1 << (firstLengthOctet & 0x1f);
    const currentBody = buf.slice(1, 1 + partialBodyLen);
    const restBuf = buf.slice(1 + partialBodyLen);
    const [nextBody, finalRestBuf] = readPacketNewFormatWithLength(restBuf);
    const packetData = new Uint8Array(currentBody.length + nextBody.length);
    packetData.set(currentBody, 0);
    packetData.set(nextBody, currentBody.length);
    return /** @type {const} */ ([packetData, finalRestBuf]);
  } else if (firstLengthOctet === 255) {
    if (buf.length < 5) {
      throw new Error("Buffer too short to read packet length");
    }
    length = (buf[1] << 24) | (buf[2] << 16) | (buf[3] << 8) | buf[4];
    headerLength += 4;
  } else {
    throw new Error("Internal error");
  }

  if (buf.length < headerLength + length) {
    throw new Error("Buffer too short for indicated packet length");
  }

  const packetData = buf.slice(headerLength, headerLength + length);
  const restBuf = buf.slice(headerLength + length);

  return /** @type {const} */ ([packetData, restBuf]);
}

/***
 * @param {Uint8Array<ArrayBuffer>} buf
 */
export function readPacket(buf) {
  if (buf.length < 2) {
    throw new Error("Buffer too short to read packet header");
  }
  const firstOctet = buf[0];
  if (!(firstOctet & 0b10000000)) {
    throw new Error("Not a valid OpenPGP packet header");
  }
  if (!(firstOctet & 0b1000000)) {
    // old format packet
    const packedTypeId = (firstOctet >> 2) & 0b00001111;
    let lengthType = firstOctet & 0b00000011;

    let length = 0;
    let headerLength = 1;
    if (lengthType === 0) {
      // one-octet length
      length = buf[1];
      headerLength += 1;
    } else if (lengthType === 1) {
      // two-octet length
      if (buf.length < 3) {
        throw new Error("Buffer too short to read packet length");
      }
      length = (buf[1] << 8) | buf[2];
      headerLength += 2;
    } else if (lengthType === 2) {
      // four-octet length
      if (buf.length < 5) {
        throw new Error("Buffer too short to read packet length");
      }
      length = (buf[1] << 24) | (buf[2] << 16) | (buf[3] << 8) | buf[4];
      headerLength += 4;
    } else if (lengthType === 3) {
      // indeterminate length
      headerLength = 1;
      length = buf.length - headerLength;
    } else {
      throw new Error("Internal error");
    }
    if (buf.length < headerLength + length) {
      throw new Error("Buffer too short for indicated packet length");
    }
    const packetData = buf.slice(headerLength, headerLength + length);
    const restBuf = buf.slice(headerLength + length);
    return /** @type const */ ([packedTypeId, false, packetData, restBuf]);
  } else {
    // New format packet

    const packetTypeId = firstOctet & 0b00111111;
    buf = buf.slice(1);
    const [packetData, restBuf] = readPacketNewFormatWithLength(buf);
    return /** @type const */ ([packetTypeId, true, packetData, restBuf]);
  }
}

/**
 *
 * @param {import("./names.mjs").PacketTypeName} typeName
 * @param {Uint8Array<ArrayBuffer>} buf
 * // returns {import("./types.js").Packet}
 */
export function parsePacket(typeName, buf) {
  // https://www.rfc-editor.org/rfc/rfc9580.html#section-5
  if (typeName === "Public Key Packet") {
    return parsePublicOrPrivateKeyPacket(buf, {
      isSubKey: false,
      isSecretKey: false,
    });
  } else if (typeName === "Public Subkey Packet") {
    return parsePublicOrPrivateKeyPacket(buf, {
      isSubKey: true,
      isSecretKey: false,
    });
  } else if (typeName === "Secret Key Packet") {
    return parsePublicOrPrivateKeyPacket(buf, {
      isSubKey: false,
      isSecretKey: true,
    });
  } else if (typeName === "Secret Subkey Packet") {
    return parsePublicOrPrivateKeyPacket(buf, {
      isSubKey: true,
      isSecretKey: true,
    });
  } else if (typeName === "User ID Packet") {
    return parseUserIdPacket(buf);
  } else if (typeName === "Signature Packet") {
    return parseSignaturePacket(buf);
  } else if (typeName === "Marker Packet") {
    return parseMarkerPacket(buf);
  } else if (typeName === "Public Key Encrypted Session Key Packet") {
    return parsePublicKeyEncryptedSessionKeyPacket(buf);
  } else if (
    typeName === "Symmetrically Encrypted and Integrity Protected Data Packet"
  ) {
    return parseSymmetricallyEncryptedAndIntegrityProtectedDataPacket(buf);
  } else if (typeName === "Symmetric Key Encrypted Session Key Packet") {
    return parseSymmetricKeyEncryptedSessionKeyPacket(buf);
  } else if (typeName === "Compressed Data Packet") {
    return parseCompressedDataPacket(buf);
  } else if (typeName === "Literal Data Packet") {
    return parseLiteralDataPacket(buf);
  } else if (typeName === "One-Pass Signature Packet") {
    return parseOnePassSignaturePacket(buf);
  } else {
    assertNever(typeName);
    throw new Error(`Unsupported packet type: ${typeName}`);
  }
}

/**
 * @param {Uint8Array<ArrayBuffer>} buf
 */
export function parseMarkerPacket(buf) {
  if (buf.length !== 3) {
    throw new Error("Invalid Marker Packet length");
  }
  const marker = String.fromCharCode(buf[0], buf[1], buf[2]);
  if (marker !== "PGP") {
    throw new Error("Invalid Marker Packet content");
  }
  return /** @type {const} */ ({
    type: /** @type {const} */ ("marker"),
  });
}

/**
 * @param {Uint8Array<ArrayBuffer>} packetBuf
 */
export function parsePublicKeyEncryptedSessionKeyPacket(packetBuf) {
  if (packetBuf.length < 1) {
    throw new Error(
      "Buffer too short to be a valid Public Key Encrypted Session Key Packet"
    );
  }
  const version = packetBuf[0];

  let buf = packetBuf.slice(1);

  if (version === 3) {
    if (buf.length < 9) {
      throw new Error(
        "Buffer too short to read Public Key Encrypted Session Key Packet"
      );
    }
    let keyId = buf.slice(0, 8);
    buf = buf.slice(8);
    const pubKeyAlgoId = buf[0];
    buf = buf.slice(1);
    const pubKeyAlgoName = pubkeyAlgoIdToName(pubKeyAlgoId);
    if (pubKeyAlgoName === "ECDH") {
      let ephemeralKeyBuf;
      [ephemeralKeyBuf, buf] = readMpiData(buf);
      if (buf.length < 1) {
        throw new Error(
          "Buffer too short to read ECDH symmetric key encoded size"
        );
      }
      if (ephemeralKeyBuf[0] !== 0x40) {
        throw new Error("Invalid EdDSA Public-Key Packet key data format");
      }
      ephemeralKeyBuf = ephemeralKeyBuf.slice(1); // Remove the 0x40 prefix

      const symmetricKeyEncodedSize = buf[0];
      buf = buf.slice(1);
      if (buf.length < symmetricKeyEncodedSize) {
        throw new Error(
          "Buffer too short to read ECDH symmetric key encoded data"
        );
      }
      const symmetricKeyEncoded = buf.slice(0, symmetricKeyEncodedSize);
      buf = buf.slice(symmetricKeyEncodedSize);

      if (buf.length !== 0) {
        throw new Error(
          "Extra data found after ECDH Public Key Encrypted Session Key Packet data"
        );
      }

      return /** @type {const} */ ({
        type: /** @type {const} */ ("Public Key Encrypted Session Key Packet"),
        version,
        keyId,
        pubKeyAlgoName,
        ephemeralKeyBuf,
        symmetricKeyEncoded,
      });
    } else if (pubKeyAlgoName === "RSA (Encrypt or Sign)") {
      let mpi;
      [mpi, buf] = readMpiData(buf);
      if (buf.length !== 0) {
        throw new Error(
          "Extra data found after RSA Public Key Encrypted Session Key Packet data"
        );
      }
      return /** @type {const} */ ({
        type: /** @type {const} */ (
          "RSA Public Key Encrypted Session Key Packet"
        ),
        version,
        keyId,
        pubKeyAlgoName,
        mpi,
      });
    } else {
      throw new Error(`Not implemented yet: ${pubKeyAlgoName}`);
    }
  } else if (version === 6) {
    if (buf.length < 1) {
      throw new Error(
        "Buffer too short to read Public Key Encrypted Session Key Packet"
      );
    }
    const size = buf[0];
    buf = buf.slice(1);

    /** @type {4 | 6 | null} */
    let keyVersion = null;
    /** @type {Uint8Array<ArrayBuffer> | null} */
    let keyFingerprint = null;
    if (size === 0) {
      // Keep nulls
    } else {
      if (buf.length < size) {
        throw new Error(
          "Buffer too short to read Public Key Encrypted Session Key Packet"
        );
      }
      const v = buf[0];
      if (v !== 4 && v !== 6) {
        throw new Error(
          `Unsupported Public Key Encrypted Session Key Packet key version: ${v}`
        );
      }
      keyVersion = v;
      if (keyVersion === 4) {
        if (size !== 21) {
          throw new Error(
            `Invalid Public Key Encrypted Session Key Packet key fingerprint size for version 4: ${size}`
          );
        }
      } else if (keyVersion === 6) {
        if (size !== 33) {
          throw new Error(
            `Invalid Public Key Encrypted Session Key Packet key fingerprint size for version 6: ${size}`
          );
        }
      } else {
        assertNever(keyVersion);
      }
      const fingerprint = buf.slice(1, size);
      keyFingerprint = fingerprint;
      buf = buf.slice(size);
    }

    const pubKeyAlgoId = buf[0];
    buf = buf.slice(1);
    const pubKeyAlgoName = pubkeyAlgoIdToName(pubKeyAlgoId);

    if (pubKeyAlgoName === "X25519") {
      if (buf.length < 32) {
        throw new Error("Buffer too short to read X25519 ephemeral key");
      }
      const ephemeralKeyBuf = buf.slice(0, 32);
      buf = buf.slice(32);
      if (buf.length < 1) {
        throw new Error(
          "Buffer too short to read X25519 symmetric key encoded size"
        );
      }
      const symmetricKeyEncodedSize = buf[0];
      buf = buf.slice(1);
      if (buf.length < symmetricKeyEncodedSize) {
        throw new Error(
          "Buffer too short to read X25519 symmetric key encoded data"
        );
      }
      const symmetricKeyEncoded = buf.slice(0, symmetricKeyEncodedSize);
      buf = buf.slice(symmetricKeyEncodedSize);
      if (buf.length !== 0) {
        throw new Error(
          "Extra data found after X25519 Public Key Encrypted Session Key Packet data"
        );
      }

      return /** @type {const} */ ({
        type: /** @type {const} */ ("Public Key Encrypted Session Key Packet"),
        version,
        keyFingerprint,
        pubKeyAlgoName,
        ephemeralKeyBuf,
        symmetricKeyEncoded,
      });
    } else {
      throw new Error(`Not implemented yet: ${pubKeyAlgoName}`);
    }
  } else {
    throw new Error(
      `Unsupported Public Key Encrypted Session Key Packet version: ${version}`
    );
  }
}

/**
 * @param {Uint8Array<ArrayBuffer>} packetBuf
 */
export function parseSymmetricallyEncryptedAndIntegrityProtectedDataPacket(
  packetBuf
) {
  if (packetBuf.length < 1) {
    throw new Error(
      "Buffer too short to be a valid Symmetrically Encrypted and Integrity Protected Data Packet"
    );
  }

  // https://www.rfc-editor.org/rfc/rfc9580.html#name-symmetrically-encrypted-and

  let buf = packetBuf;
  const version = buf[0];
  if (version !== 1 && version !== 2) {
    throw new Error(
      `Unsupported Symmetrically Encrypted and Integrity Protected Data Packet version: ${version}`
    );
  }
  buf = buf.slice(1);

  if (version === 2) {
    if (buf.length < 3 + 32) {
      throw new Error(
        "Buffer too short to read Symmetrically Encrypted and Integrity Protected Data Packet"
      );
    }
    const cipherAlgoId = buf[0];
    const cipherAlgoName = symmetricIdToName(cipherAlgoId);
    const aeadAlgoId = buf[1];
    const chunkSize = buf[2];
    buf = buf.slice(3);
    const salt = buf.slice(0, 32);
    buf = buf.slice(32);
    const encryptedData = buf;
    return /** @type {const} */ ({
      type: /** @type {const} */ (
        "Symmetrically Encrypted and Integrity Protected Data Packet"
      ),
      version,
      cipherAlgoName,
      aeadAlgoId,
      chunkSize,
      salt,
      encryptedData,
    });
  }

  return /** @type {const} */ ({
    type: /** @type {const} */ (
      "Symmetrically Encrypted and Integrity Protected Data Packet"
    ),
    version,
    encryptedData: buf,
  });
}

/**
 * @param {Uint8Array<ArrayBuffer>} packetBuf
 */
export function parseSymmetricKeyEncryptedSessionKeyPacket(packetBuf) {
  return /** @type {const} */ ({
    type: /** @type {const} */ ("Symmetric Key Encrypted Session Key Packet"),
    version: 4,
  });
}

/**
 * @param {Uint8Array<ArrayBuffer>} packetBuf
 */
export function parseCompressedDataPacket(packetBuf) {
  if (packetBuf.length < 1) {
    throw new Error("Buffer too short to be a valid Compressed Data Packet");
  }
  const compressionAlgoId = packetBuf[0];
  let buf = packetBuf.slice(1);
  const compressionAlgoName = compressionAlgoIdToName(compressionAlgoId);

  return /** @type {const} */ ({
    type: /** @type {const} */ ("Compressed Data Packet"),
    data: buf,
    compressionAlgoName,
  });
}

/**
 * @param {Uint8Array<ArrayBuffer>} packetBuf
 */
export function parseOnePassSignaturePacket(packetBuf) {
  if (packetBuf.length < 1) {
    throw new Error("Buffer too short to be a valid One-Pass Signature Packet");
  }
  let buf = packetBuf;
  const version = buf[0];
  if (version !== 3 && version !== 6) {
    throw new Error(
      `Unsupported One-Pass Signature Packet version: ${version}`
    );
  }
  buf = buf.slice(1);
  return /** @type {const} */ ({
    type: /** @type {const} */ ("One-Pass Signature Packet"),
    version,
    unparsedData: buf,
  });
}
/**
 * @param {Uint8Array<ArrayBuffer>} packetBuf
 */
export function parseLiteralDataPacket(packetBuf) {
  if (packetBuf.length < 1) {
    throw new Error("Buffer too short to be a valid Literal Data Packet");
  }
  const formattingType = packetBuf[0];
  let buf = packetBuf.slice(1);

  if (buf.length < 1) {
    throw new Error(
      "Buffer too short to read Literal Data Packet filename length"
    );
  }
  const filenameLength = buf[0];
  buf = buf.slice(1);
  if (buf.length < filenameLength) {
    throw new Error("Buffer too short to read Literal Data Packet filename");
  }
  const fileName = new TextDecoder().decode(buf.slice(0, filenameLength));
  buf = buf.slice(filenameLength);
  if (buf.length < 4) {
    throw new Error("Buffer too short to read Literal Data Packet timestamp");
  }
  const timestamp = (buf[0] << 24) | (buf[1] << 16) | (buf[2] << 8) | buf[3];
  buf = buf.slice(4);

  const data = buf;

  const formattingTypeName =
    formattingType === 0x62
      ? "binary"
      : formattingType === 0x75
      ? "utf8"
      : formattingType === 0x74
      ? "text"
      : "";
  if (!formattingTypeName) {
    throw new Error(
      `Unsupported Literal Data Packet formatting type: ${formattingType}`
    );
  }

  return /** @type {const} */ ({
    type: /** @type {const} */ ("Literal Data Packet"),
    fileName,
    timestamp,
    data,
    formattingTypeName,
  });
}

/**
 * @param {Uint8Array<ArrayBuffer>} buf
 */
export function readKDFParams(buf) {
  if (buf.length < 1) {
    throw new Error("Buffer too short to read KDF parameters");
  }
  const size = buf[0];
  if (size === 0 || size === 0xff) {
    throw new Error(`Invalid KDF parameters length: ${size}`);
  }
  if (buf.length < 1 + size) {
    throw new Error("Buffer too short for indicated KDF parameters length");
  }
  if (size !== 3) {
    throw new Error(`Unsupported KDF parameters length: ${size}`);
  }
  const one = buf[1];
  if (one !== 1) {
    throw new Error(`Unsupported KDF parameters format: ${one}`);
  }
  const hashId = buf[2];
  const symmetricAlgoId = buf[3];
  return /** @type {const} */ ([
    {
      hashName: hashIdToName(hashId),
      symmetricAlgoName: symmetricIdToName(symmetricAlgoId),
    },
    buf.slice(1 + size),
  ]);
}

/**
 * @param {Uint8Array<ArrayBuffer>} packetBuf
 * @param {{isSubKey: boolean, isSecretKey: boolean}} param2
 */
export function parsePublicOrPrivateKeyPacket(
  packetBuf,
  { isSubKey, isSecretKey }
) {
  if (packetBuf.length < 6) {
    throw new Error("Buffer too short to be a valid Public-Key Packet");
  }
  const version = packetBuf[0];
  if (version === 4 || version === 6) {
    const timestamp =
      (packetBuf[1] << 24) |
      (packetBuf[2] << 16) |
      (packetBuf[3] << 8) |
      packetBuf[4];

    const pubkeyAlgoId = packetBuf[5];
    const pubkeyAlgoName = pubkeyAlgoIdToName(pubkeyAlgoId);

    let offset = 6;

    if (version === 6) {
      if (packetBuf.length < offset + 4) {
        throw new Error(
          "Buffer too short to read Public-Key Packet validity period"
        );
      }
      // Not used for now
      const octetCountForKeyBuf =
        (packetBuf[offset] << 24) |
        (packetBuf[offset + 1] << 16) |
        (packetBuf[offset + 2] << 8) |
        packetBuf[offset + 3];

      offset += 4;
    }

    let buf = packetBuf.slice(offset);

    // https://www.rfc-editor.org/rfc/rfc9580.html#name-public-key-algorithms
    if (pubkeyAlgoName === "EdDSALegacy") {
      // EdDSALegacy
      let oid;
      [oid, buf] = readOid(buf);
      if (!areBufsEqual(oid, oids.Ed25519Legacy)) {
        throw new Error("Unsupported OID in EdDSA Public-Key Packet");
      }
      let pubkeyBuf;
      [pubkeyBuf, buf] = readMpiData(buf);
      if (pubkeyBuf.length !== 33) {
        throw new Error(
          "Invalid EdDSA Public-Key Packet key data length: " + pubkeyBuf.length
        );
      }
      if (pubkeyBuf[0] !== 0x40) {
        throw new Error("Invalid EdDSA Public-Key Packet key data format");
      }
      pubkeyBuf = pubkeyBuf.slice(1); // Remove the 0x40 prefix

      if (!isSecretKey) {
        if (buf.length !== 0) {
          throw new Error(
            "Extra data found after EdDSA Public-Key Packet key data len=" +
              buf.length
          );
        }
        return /** @type {const} */ ({
          type: /** @type {const} */ ("public key"),
          isSubKey,
          version: version,
          timestamp,
          pubkeyAlgoName,
          pubkey: pubkeyBuf,
          oidName: "Ed25519Legacy",
        });
      } else {
        if (buf.length < 1) {
          throw new Error("Not enought buf");
        }
        if (buf[0] !== 0) {
          throw new Error("Encrypted secret key is not supported yet");
        }
        buf = buf.slice(1);

        const mpiHeaderChecksum = buf.length > 2 ? buf[0] + buf[1] : 0;
        let privKeyBuf;
        [privKeyBuf, buf] = readMpiData(buf);
        if (privKeyBuf.length > 32) {
          throw new Error(
            "Too long EdDSA Public-Key Packet private key data length: " +
              privKeyBuf.length
          );
        } else if (privKeyBuf.length == 32) {
          // normal case
        } else {
          // TODO: This might happen due to MPI encoding

          throw new Error(
            "Invalid EdDSA Public-Key Packet private key data length: " +
              privKeyBuf.length
          );
          /*
          const newBuf = new Uint8Array(32).fill(0);
          newBuf.set(privKeyBuf, 32 - privKeyBuf.length);
          privKeyBuf = newBuf;
          */
        }
        if (buf.length < 2) {
          throw new Error("Not enought buf");
        }
        const checksum = buf.slice(0, 2);
        buf = buf.slice(2);

        const checksumCalculated = [...privKeyBuf].reduce(
          (acc, cur) => acc + cur,
          mpiHeaderChecksum
        );
        if (checksumCalculated % 0x10000 !== (checksum[0] << 8) + checksum[1]) {
          console.info({
            privKeyBuf,
            checksumCalculated,
            checksum,
          });
          throw new Error(
            `Incorrect checksum on secret key eddsalegacy packet`
          );
        }

        if (buf.length !== 0) {
          console.info({ buf });
          throw new Error(
            "Extra data found after EdDSA Private-Key Packet key data size=" +
              buf.length
          );
        }
        {
          const [secretKey] = getSecretKeysFromEd25519Secret(privKeyBuf);
          if (
            !areBufsEqual(pubkeyBuf, new Uint8Array(privKeyToPubKey(secretKey)))
          ) {
            throw new Error(
              "Ed25519 Secret-Key Packet private key does not match public key"
            );
          }
        }

        return /** @type {const} */ ({
          type: /** @type {const} */ ("secret key"),
          isSubKey,
          version: version,
          timestamp,
          pubkeyAlgoName,
          pubkey: pubkeyBuf,
          secretkey: privKeyBuf,
          oidName: "Ed25519Legacy",
        });
      }
    } else if (pubkeyAlgoName === "Ed25519") {
      // Ed25519
      const pubkey = buf.slice(0, 32);
      buf = buf.slice(32);

      if (!isSecretKey) {
        if (buf.length !== 0) {
          throw new Error(
            "Invalid Ed25519 Public-Key Packet key data length, got " +
              buf.length
          );
        }
        return /** @type {const} */ ({
          type: /** @type {const} */ ("public key"),
          isSubKey,
          version,
          timestamp,
          pubkeyAlgoName,
          pubkey,
        });
      } else {
        if (buf.length < 1) {
          throw new Error(
            "Buffer too short to read Ed25519 Secret-Key Packet data"
          );
        }
        const isPasswordProtected = buf[0] !== 0;
        buf = buf.slice(1);
        if (isPasswordProtected) {
          throw new Error(
            "Password-protected Ed25519 Secret-Key Packets are not supported"
          );
        }
        if (buf.length < 32) {
          throw new Error(
            "Buffer too short to read Ed25519 Secret-Key Packet private key"
          );
        }
        const privkey = buf.slice(0, 32);
        buf = buf.slice(32);

        if (buf.length !== 0) {
          throw new Error(
            "Invalid Ed25519 Secret-Key Packet key data length, got " +
              buf.length
          );
        }

        {
          const [secretKey] = getSecretKeysFromEd25519Secret(privkey);
          if (
            !areBufsEqual(pubkey, new Uint8Array(privKeyToPubKey(secretKey)))
          ) {
            throw new Error(
              "Ed25519 Secret-Key Packet private key does not match public key"
            );
          }
        }

        return /** @type {const} */ ({
          type: /** @type {const} */ ("secret key"),
          isSubKey,
          version,
          timestamp,
          pubkeyAlgoName,
          pubkey,
          secretkey: privkey,
        });
      }
    } else if (pubkeyAlgoName === "ECDH") {
      // ECDH public key algorithm
      let oid;
      [oid, buf] = readOid(buf);
      if (!areBufsEqual(oid, oids.Curve25519Legacy)) {
        throw new Error("Unsupported OID for ECDH Public-Key Packet");
      }
      let pubkeyBuf;
      [pubkeyBuf, buf] = readMpiData(buf);

      if (pubkeyBuf.length !== 33) {
        throw new Error(
          "Invalid ECDH Public-Key Packet key data length: " + pubkeyBuf.length
        );
      }
      if (pubkeyBuf[0] !== 0x40) {
        throw new Error("Invalid ECDH Public-Key Packet key data format");
      }
      pubkeyBuf = pubkeyBuf.slice(1); // Remove the 0x40 prefix

      let kdfParams;
      [kdfParams, buf] = readKDFParams(buf);

      if (!isSecretKey) {
        if (buf.length !== 0) {
          throw new Error(
            "Extra data found after ECDH Public-Key Packet key data"
          );
        }
        return /** @type {const} */ ({
          type: /** @type {const} */ ("public key"),
          isSubKey,
          version,
          timestamp,
          pubkey: pubkeyBuf,
          pubkeyAlgoName,
          kdfParams,
          oidName: "Curve25519Legacy",
        });
      } else {
        if (buf.length < 1) {
          throw new Error("Not enought buf");
        }
        if (buf[0] !== 0) {
          throw new Error("Encrypted secret key is not supported yet");
        }
        buf = buf.slice(1);

        const mpiHeaderChecksum = buf.length > 2 ? buf[0] + buf[1] : 0;
        let privKeyBuf;
        [privKeyBuf, buf] = readMpiData(buf);
        if (privKeyBuf.length !== 32) {
          throw new Error(
            "Invalid EdDSA Public-Key Packet private key data length: " +
              privKeyBuf.length
          );
        }
        if (buf.length < 2) {
          throw new Error("Not enought buf");
        }
        const checksum = buf.slice(0, 2);
        buf = buf.slice(2);

        const checksumCalculated = [...privKeyBuf].reduce(
          (acc, cur) => acc + cur,
          mpiHeaderChecksum
        );
        if (checksumCalculated % 0x10000 !== (checksum[0] << 8) + checksum[1]) {
          console.info({
            privKeyBuf,
            checksumCalculated,
            checksum,
          });
          throw new Error(`Incorrect checksum on secret key ecdh`);
        }

        if (buf.length !== 0) {
          console.info({ buf });
          throw new Error(
            "Extra data found after ecdh Private-Key Packet key data size=" +
              buf.length
          );
        }

        privKeyBuf = new Uint8Array([...privKeyBuf].reverse());
        {
          const pubkeyCalculated = new Uint8Array(
            x25519secretToPublicKey(privKeyBuf)
          );
          if (!areBufsEqual(pubkeyBuf, pubkeyCalculated)) {
            console.info({
              privKeyBuf,
              pubkeyBuf,
              pubkeyCalculated,
            });
            throw new Error(
              "ECDH Secret-Key Packet private key does not match public key"
            );
          }
        }

        return /** @type {const} */ ({
          type: /** @type {const} */ ("secret key"),
          isSubKey,
          version,
          timestamp,
          pubkey: pubkeyBuf,
          secretkey: privKeyBuf,
          pubkeyAlgoName,
          kdfParams,
          oidName: "Curve25519Legacy",
        });
      }
    } else if (pubkeyAlgoName === "X25519") {
      const pubkey = buf.slice(0, 32);
      buf = buf.slice(32);

      if (!isSecretKey) {
        if (buf.length !== 0) {
          throw new Error(
            "Invalid Curve25519 Public-Key Packet key data length, got " +
              buf.length
          );
        }
        return /** @type {const} */ ({
          type: /** @type {const} */ ("public key"),
          isSubKey,
          version,
          timestamp,
          pubkeyAlgoName,
          pubkey,
        });
      } else {
        if (buf.length < 1) {
          throw new Error(
            "Buffer too short to read Ed25519 Secret-Key Packet data"
          );
        }
        const isPasswordProtected = buf[0] !== 0;
        buf = buf.slice(1);
        if (isPasswordProtected) {
          throw new Error(
            "Password-protected Ed25519 Secret-Key Packets are not supported"
          );
        }
        if (buf.length < 32) {
          throw new Error(
            "Buffer too short to read Ed25519 Secret-Key Packet private key"
          );
        }
        const secretkey = buf.slice(0, 32);
        buf = buf.slice(32);

        if (buf.length !== 0) {
          throw new Error(
            "Invalid Curve25519 Secret-Key Packet key data length, got " +
              buf.length
          );
        }

        {
          const pubkeyCalculated = new Uint8Array(
            x25519secretToPublicKey(secretkey)
          );
          if (!areBufsEqual(pubkey, pubkeyCalculated)) {
            throw new Error(
              "X25519 Secret-Key Packet private key does not match public key"
            );
          }
        }

        return /** @type {const} */ ({
          type: /** @type {const} */ ("secret key"),
          isSubKey,
          version,
          timestamp,
          pubkeyAlgoName,
          pubkey,
          secretkey,
        });
      }
    } else {
      throw new Error(
        `Unsupported Public-Key Packet algorithm: ${pubkeyAlgoId}`
      );
    }
  } else {
    throw new Error(`Unsupported Public-Key Packet version: ${version}`);
  }
}

/**
 *
 * @param {Uint8Array<ArrayBuffer>} data
 */
export function parsePackets(data) {
  let out = /** @type {{
    packetTypeName: import("./names.mjs").PacketTypeName;
    isNewFormat: boolean;
    packetData: Uint8Array<ArrayBuffer>;
    parsedPacket: ReturnType<typeof parsePacket>;
  }[]} */ ([]);

  let buf = data;
  while (true) {
    let packetTypeId;
    let packetData;
    let isNewFormat;

    [packetTypeId, isNewFormat, packetData, buf] = readPacket(buf);
    const packetTypeName = packetTypeIdToName(packetTypeId);
    const parsedPacket = parsePacket(packetTypeName, packetData);

    out.push({
      packetTypeName: packetTypeIdToName(packetTypeId),
      isNewFormat,
      packetData,
      parsedPacket,
    });
    if (buf.length === 0) {
      break;
    }
  }
  return out;
}

/**
 * @param {Uint8Array<ArrayBuffer>} packetBuf
 */
export function parseUserIdPacket(packetBuf) {
  // https://www.rfc-editor.org/rfc/rfc2822.html
  const text = new TextDecoder("utf-8").decode(packetBuf);
  return /** @type {const} */ ({
    type: /** @type {const} */ ("user id"),
    text,
  });
}

/**
 * @param {Uint8Array<ArrayBuffer>} buf
 * @param {4|6} version
 */
export function readSignatureSubPacket(buf, version) {
  // https://www.rfc-editor.org/rfc/rfc9580.html#name-signature-subpacket-specifi
  let length = 0;
  let headerLength = 0;
  if (buf.length < 1) {
    throw new Error("Buffer too short to read signature subpacket length");
  }
  const firstOctet = buf[0];
  if (firstOctet < 192) {
    length = firstOctet;
    headerLength = 1;
  } else if (firstOctet >= 192 && firstOctet < 255) {
    if (buf.length < 2) {
      throw new Error("Buffer too short to read signature subpacket length");
    }
    const secondOctet = buf[1];
    length = ((firstOctet - 192) << 8) + secondOctet + 192;
    headerLength = 2;
  } else if (firstOctet === 255) {
    if (buf.length < 5) {
      throw new Error("Buffer too short to read signature subpacket length");
    }
    length = (buf[1] << 24) | (buf[2] << 16) | (buf[3] << 8) | buf[4];
    headerLength = 5;
  } else {
    throw new Error("Internal error");
  }
  if (buf.length < headerLength + length) {
    throw new Error(
      `Buffer too short for indicated signature subpacket length, ` +
        `buf.length=${buf.length}, headerLength=${headerLength}, length=${length}`
    );
  }
  if (length === 0) {
    throw new Error("Invalid signature subpacket length: 0");
  }
  const subPacketBuf = buf.slice(headerLength, headerLength + length);
  const restBuf = buf.slice(headerLength + length);

  const typeId = subPacketBuf[0] & 0b01111111;
  const typeName = signatureSubPacketTypeIdToName(typeId);
  const isCritical = (subPacketBuf[0] & 0b10000000) !== 0;

  const dataBuf = subPacketBuf.slice(1);
  let dataParsed;
  if (typeName === "Issuer Fingerprint") {
    const versionInPacket = dataBuf[0];
    if (versionInPacket !== version) {
      throw new Error(
        `Signature subpacket version mismatch: expected ${version}, got ${versionInPacket}`
      );
    }
    if (version === 4) {
      if (dataBuf.length !== 21) {
        throw new Error("Invalid signature subpacket length for version 4");
      }
    } else if (version === 6) {
      if (dataBuf.length !== 33) {
        throw new Error("Invalid signature subpacket length for version 6");
      }
    } else {
      assertNever(version);
    }
    dataParsed = /** @type {const} */ ({
      typeName,
      version: versionInPacket,
      fingerprint: dataBuf.slice(1),
    });
  } else if (typeName === "Signature Creation Time") {
    if (dataBuf.length !== 4) {
      throw new Error(
        "Invalid signature subpacket length for signature creation time"
      );
    }
    const timestamp =
      (dataBuf[0] << 24) | (dataBuf[1] << 16) | (dataBuf[2] << 8) | dataBuf[3];
    dataParsed = /** @type {const} */ ({
      typeName,
      timestamp,
    });
  } else if (typeName === "Key Expiration Time") {
    if (dataBuf.length !== 4) {
      throw new Error(
        "Invalid signature subpacket length for signature expiration time"
      );
    }
    const timestamp =
      (dataBuf[0] << 24) | (dataBuf[1] << 16) | (dataBuf[2] << 8) | dataBuf[3];
    dataParsed = /** @type {const} */ ({
      /** Added to creation time */
      typeName,
      timestamp,
    });
  } else if (typeName === "Key Flags") {
    // https://www.rfc-editor.org/rfc/rfc9580.html#name-key-flags
    dataParsed = /** @type {const} */ ({
      typeName,
      data: dataBuf,
    });
  } else if (typeName === "Preferred Symmetric Ciphers for v1 SEIPD") {
    dataParsed = /** @type {const} */ ({
      typeName,
      data: dataBuf,
    });
  } else if (typeName === "Preferred Hash Algorithms") {
    dataParsed = /** @type {const} */ ({
      typeName,
      data: dataBuf,
    });
  } else if (typeName === "Preferred Compression Algorithms") {
    dataParsed = /** @type {const} */ ({
      typeName,
      data: dataBuf,
    });
  } else if (typeName === "Key Server Preferences") {
    dataParsed = /** @type {const} */ ({
      typeName,
      data: dataBuf,
    });
  } else if (typeName === "Features") {
    dataParsed = /** @type {const} */ ({
      typeName,
      data: dataBuf,
    });
  } else if (typeName === "Issuer Key ID") {
    if (version > 4) {
      throw new Error("Issuer Key ID subpacket not supported in version > 4");
    }
    dataParsed = /** @type {const} */ ({
      typeName,
      keyid: dataBuf,
    });
  } else if (typeName === "Preferred AEAD Ciphersuites") {
    dataParsed = /** @type {const} */ ({
      typeName,
      data: dataBuf,
    });
  } else {
    throw new Error(`Unsupported signature subpacket type: ${typeId}`);
  }

  return /** @type {const} */ ([
    {
      isCritical,
      ...dataParsed,
    },
    restBuf,
  ]); // TODO
}

/**
 * @param {Uint8Array<ArrayBuffer>} subPacketsBuf
 * @param {4|6} version
 */
export function readSignatureSubPackets(subPacketsBuf, version) {
  let buf = subPacketsBuf;
  const out =
    /** @type {(ReturnType<typeof readSignatureSubPacket>)[0][]} */ ([]);
  while (buf.length > 0) {
    let subPacket;
    [subPacket, buf] = readSignatureSubPacket(buf, version);

    out.push(subPacket);
  }

  const keyId = out.find((sp) => sp.typeName === "Issuer Key ID");
  const fingerprint = out.find((sp) => sp.typeName === "Issuer Fingerprint");
  if (keyId && fingerprint) {
    throw new Error("TODO: Validate that Key ID matches Fingerprint");
  }

  return out;
}

/** @typedef {ReturnType<typeof readSignatureSubPackets>} SignatureSubpackets */
/** @typedef {ReturnType<typeof readSignatureSubPacket>} SignatureSubpacket */

/**
 * @param {Uint8Array<ArrayBuffer>} packetBuf
 */
export function parseSignaturePacket(packetBuf) {
  // https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.3

  if (packetBuf.length < 6) {
    throw new Error("Buffer too short to be a valid Signature Packet");
  }
  const version = packetBuf[0];
  if (version !== 4 && version !== 6) {
    throw new Error(`Unsupported Signature Packet version: ${version}`);
  }

  // https://www.rfc-editor.org/rfc/rfc9580.html#signature-types
  const sigTypeId = packetBuf[1];

  const sigTypeName = sigTypeIdToName(
    /** @type {import("./names.mjs").SigTypeId} */ (sigTypeId)
  );
  if (!sigTypeName) {
    throw new Error(`Unsupported Signature Packet type: ${sigTypeId}`);
  }

  // https://www.rfc-editor.org/rfc/rfc9580.html#pubkey-algos
  const pubkeyAlgoId = packetBuf[2];
  const pubkeyAlgoName = pubkeyAlgoIdToName(pubkeyAlgoId);

  // https://www.rfc-editor.org/rfc/rfc9580.html#hash-algorithms-registry
  const hashAlgoId = packetBuf[3];
  const hashAlgoName = hashIdToName(hashAlgoId);

  let buf = packetBuf.slice(4);

  let hashedSubpacketsLen;
  if (version === 4) {
    if (buf.length < 2) {
      throw new Error("Buffer too short to read hashed subpackets length");
    }
    hashedSubpacketsLen = (buf[0] << 8) | buf[1];
    buf = buf.slice(2);
  } else if (version === 6) {
    if (buf.length < 4) {
      throw new Error("Buffer too short to read hashed subpackets length");
    }
    hashedSubpacketsLen =
      (buf[0] << 24) | (buf[1] << 16) | (buf[2] << 8) | buf[3];
    buf = buf.slice(4);
  } else {
    assertNever(version);
  }

  const hashedSubpacketsBuf = buf.slice(0, hashedSubpacketsLen);
  buf = buf.slice(hashedSubpacketsLen);

  const hashedSubpackets = readSignatureSubPackets(
    hashedSubpacketsBuf,
    version
  );

  let unhashedSubpacketsLen;
  if (version === 4) {
    if (buf.length < 2) {
      throw new Error("Buffer too short to read unhashed subpackets length");
    }
    unhashedSubpacketsLen = (buf[0] << 8) | buf[1];
    buf = buf.slice(2);
  } else if (version === 6) {
    if (buf.length < 4) {
      throw new Error("Buffer too short to read unhashed subpackets length");
    }
    unhashedSubpacketsLen =
      (buf[0] << 24) | (buf[1] << 16) | (buf[2] << 8) | buf[3];
    buf = buf.slice(4);
  } else {
    assertNever(version);
  }

  const unhashedSubpacketsBuf = buf.slice(0, unhashedSubpacketsLen);
  buf = buf.slice(unhashedSubpacketsLen);

  const unhashedSubpackets = readSignatureSubPackets(
    unhashedSubpacketsBuf,
    version
  );

  const lastTwoBytesOfHash = buf.slice(0, 2);
  buf = buf.slice(2);

  /** @type {null | Uint8Array<ArrayBuffer>} */
  let salt = null;
  if (version === 6) {
    const saltLen = buf[0];
    buf = buf.slice(1);
    salt = buf.slice(0, saltLen);
    buf = buf.slice(saltLen);
  }

  let signature;

  if (pubkeyAlgoName === "EdDSALegacy") {
    // EdDSALegacy
    let r;
    [r, buf] = readMpiData(buf);
    if (r.length !== 32) {
      throw new Error("Invalid EdDSA signature r length: " + r.length);
    }
    let s;
    [s, buf] = readMpiData(buf);
    if (s.length !== 32) {
      throw new Error("Invalid EdDSA signature s length");
    }
    if (buf.length !== 0) {
      throw new Error("Extra data found after EdDSA signature");
    }
    signature = {
      r,
      s,
    };
  } else if (pubkeyAlgoName === "Ed25519") {
    if (buf.length !== 64) {
      throw new Error("Invalid Ed25519 signature length");
    }
    const r = buf.slice(0, 32);
    const s = buf.slice(32, 64);
    signature = {
      r,
      s,
    };
    buf = buf.slice(64);
  } else if (pubkeyAlgoName === "RSA (Encrypt or Sign)") {
    let d_m;
    [d_m, buf] = readMpiData(buf);
    if (buf.length !== 0) {
      throw new Error("Extra data found after RSA signature");
    }

    return /** @type {const} */ ({
      type: /** @type {const} */ ("rsa signature"),
      version,
      sigTypeName,
      pubkeyAlgoName,
      hashAlgoName,
      salt,
      signature: d_m,
      hashedSubpackets,
      unhashedSubpackets,
      lastTwoBytesOfHash,
    });
  } else {
    throw new Error(
      `Unsupported Signature Packet public key algorithm: ${pubkeyAlgoId} ${pubkeyAlgoName}`
    );
  }

  // TODO: Check that pubkey version matches signature version
  return /** @type {const} */ ({
    type: /** @type {const} */ ("signature"),
    version,
    sigTypeName,
    pubkeyAlgoName,
    hashAlgoName,
    salt,
    signature,
    hashedSubpackets,
    unhashedSubpackets,
    lastTwoBytesOfHash,
  });
}
