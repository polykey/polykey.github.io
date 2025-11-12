import {
  hashNameToId,
  oids,
  pubkeyAlgoNameToId,
  symmetricIdToName,
  symmetricNameToId,
} from "./names.mjs";
import {
  addPacketHeader,
  packOid,
  packPublicKeyPacket,
  packSignaturePacket,
} from "./packets.pack.mjs";
import {
  parseCompressedDataPacket,
  parseLiteralDataPacket,
  parsePackets,
  parsePublicOrPrivateKeyPacket,
  parseSignaturePacket,
} from "./packets.read.mjs";
import {
  areBufsEqual,
  getHash,
  getPublicKeyFingerprint,
  kdf,
  packArmored,
} from "./utils.mjs";
import { assertNever } from "../utils/assertNever.mjs";
import { joinBuffers } from "../utils/bytes.mjs";
import { sha1 } from "../lib-hashes/sha1.mjs";
import { getSignatureHashingData, verifySignature } from "./signatures.mjs";
import { p } from "../lib-ed25519/ed25519.mjs";

/**
 * @typedef {(
 *   Extract<ReturnType<typeof parsePublicOrPrivateKeyPacket>, { pubkeyAlgoName: "ECDH" }>
 * )} ECDHPublicKeyPacket
 */

/**
 * @param {ECDHPublicKeyPacket} publicKeyPacket
 */
function get_ecdh_key_v4_fingerprint(publicKeyPacket) {
  return getPublicKeyFingerprint(
    packPublicKeyPacket({
      isSubKey: true,
      type: "public key",
      pubkeyAlgoName: publicKeyPacket.pubkeyAlgoName,
      pubkey: publicKeyPacket.pubkey,
      kdfParams: publicKeyPacket.kdfParams,
      oidName: publicKeyPacket.oidName,
      timestamp: publicKeyPacket.timestamp,
      version: publicKeyPacket.version,
    }),
    4
  );
}

/**
 * @param {ReturnType<typeof parsePackets>} messagePackets
 * @param {ECDHPublicKeyPacket} publicKeyPacket
 */
export function find_message_ecdh_pkesk(messagePackets, publicKeyPacket) {
  if (publicKeyPacket.version !== 4) {
    throw new Error("Only version 4 ECDH keys are supported");
  }
  const ecdh_public_fingerprint = get_ecdh_key_v4_fingerprint(publicKeyPacket);

  const keyId = ecdh_public_fingerprint.slice(-8);

  for (const pkt of messagePackets.map((p) => p.parsedPacket)) {
    if (
      pkt.type === "Public Key Encrypted Session Key Packet" &&
      pkt.pubKeyAlgoName === "ECDH" &&
      areBufsEqual(pkt.keyId, keyId)
    ) {
      return pkt;
    }
  }
  throw new Error(
    "No matching Public Key Encrypted Session Key Packet found in message"
  );
}

/**
 * @param {ReturnType<typeof parsePackets>} messagePackets
 * @param {ECDHPublicKeyPacket} publicKeyPacket
 * @param {Uint8Array<ArrayBuffer>} sharedPoint
 */
export async function get_message_ecdh_session_key(
  messagePackets,
  publicKeyPacket,
  sharedPoint
) {
  const pkesk = find_message_ecdh_pkesk(messagePackets, publicKeyPacket);

  const ecdh_public_fingerprint = get_ecdh_key_v4_fingerprint(publicKeyPacket);

  if (
    publicKeyPacket.kdfParams.symmetricAlgoName !== "AES with 128-bit key [AES]"
  ) {
    throw new Error("Unsupported symmetric algorithm in KDF params");
  }
  const KEK_alg_ID = symmetricNameToId(
    publicKeyPacket.kdfParams.symmetricAlgoName
  );

  const kdfOut = kdf(
    new Uint8Array(sharedPoint),
    // AES with 128-bit key
    16 * 8,
    joinBuffers(
      packOid(oids.Curve25519Legacy),
      new Uint8Array([
        pubkeyAlgoNameToId(publicKeyPacket.pubkeyAlgoName),
        3,
        1,
        hashNameToId(publicKeyPacket.kdfParams.hashName),
        KEK_alg_ID,
        0x41,
        0x6e,
        0x6f,
        0x6e,
        0x79,
        0x6d,
        0x6f,
        0x75,
        0x73,
        0x20,
        0x53,
        0x65,
        0x6e,
        0x64,
        0x65,
        0x72,
        0x20,
        0x20,
        0x20,
        0x20,
      ]),
      ecdh_public_fingerprint
    )
  );

  if (kdfOut.length !== 16) {
    throw new Error("KDF output length is not 16 bytes (aes128)");
  }

  const kek = await crypto.subtle.importKey(
    "raw",
    kdfOut,
    { name: "AES-KW" },
    true,
    ["unwrapKey"]
  );

  const unwrappedKey = await crypto.subtle.unwrapKey(
    "raw", // format of the unwrapped key output
    pkesk.symmetricKeyEncoded,
    kek,
    { name: "AES-KW" }, // wrapping algorithm (RFC3394)
    {
      name: "HMAC",
      hash: "SHA-256",
    },
    true, // extractable
    ["sign"] // usages (adjust as needed)
  );
  // dir({ unwrappedKey });
  // export raw bytes of the unwrapped key
  const raw = await crypto.subtle.exportKey("raw", unwrappedKey);

  const sessionKey = parseWrappedSessionKey_v4(new Uint8Array(raw));

  return sessionKey;
}

/**
 * @param {Uint8Array<ArrayBuffer>} rawBuf
 */
function parseWrappedSessionKey_v4(rawBuf) {
  let buf = rawBuf;
  if (buf.length < 1) {
    throw new Error("Invalid wrapped session key");
  }
  const symmetricAlgoId = buf[0];
  buf = buf.slice(1);
  const symmetricAlgoName = symmetricIdToName(symmetricAlgoId);
  const keyLenBytes =
    symmetricAlgoName === "AES with 128-bit key [AES]"
      ? 16
      : symmetricAlgoName === "AES with 192-bit key"
      ? 24
      : symmetricAlgoName === "AES with 256-bit key"
      ? 32
      : null;

  if (!keyLenBytes) {
    throw new Error(
      "Unsupported symmetric algorithm for wrapped session key: " +
        symmetricAlgoName
    );
  }
  if (buf.length < keyLenBytes) {
    throw new Error("Invalid wrapped session key length");
  }
  const wrappedKey = buf.slice(0, keyLenBytes);
  buf = buf.slice(keyLenBytes);
  if (buf.length < 2) {
    throw new Error("Invalid wrapped session key, missing checksum");
  }
  const checksum = (buf[0] << 8) | buf[1];
  buf = buf.slice(2);
  const computedChecksum = wrappedKey.reduce((a, b) => a + b, 0) & 0xffff;
  if (checksum !== computedChecksum) {
    throw new Error("Invalid wrapped session key, checksum mismatch");
  }
  if (buf.length !== 21 && buf.length !== 13 && buf.length !== 5) {
    throw new Error(
      "Invalid wrapped session key, unexpected padding length=" + buf.length
    );
  }
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] !== buf.length) {
      throw new Error(
        "Invalid wrapped session key, unexpected padding byte at index " + i
      );
    }
  }
  return {
    symmetricAlgoName,
    sessionKey: wrappedKey,
  };
}

/**
 * @param {ReturnType<typeof parsePackets>} messagePackets
 * @param {import("./names.mjs").SymmetricAlgoName} symmetricAlgoName
 * @param {Uint8Array<ArrayBuffer>} sessionKey
 */
export async function decrypt_message_v4(
  messagePackets,
  symmetricAlgoName,
  sessionKey
) {
  let seipd;
  for (const pkt of messagePackets.map((p) => p.parsedPacket)) {
    if (
      pkt.type === "Symmetrically Encrypted and Integrity Protected Data Packet"
    ) {
      seipd = pkt;
      break;
    }
  }
  if (!seipd) {
    throw new Error(
      "No Symmetrically Encrypted and Integrity Protected Data Packet found in message"
    );
  }

  const algoName = symmetricAlgoName;
  if (
    algoName !== "AES with 128-bit key [AES]" &&
    algoName !== "AES with 192-bit key" &&
    algoName !== "AES with 256-bit key"
  ) {
    throw new Error("Unsupported symmetric algorithm: " + algoName);
  }
  const data = await decrypt_aes_cfb(
    seipd.encryptedData,
    sessionKey,
    new Uint8Array(16).fill(0)
  );
  if (data.length < 18 + 2 + 20) {
    throw new Error("Decrypted data is too short");
  }
  if (data[14] !== data[14 + 2] || data[15] !== data[15 + 2]) {
    throw new Error("Decrypted data has invalid prefix bytes");
  }
  const hashingData = data.slice(0, data.length - 20);
  const hash = new Uint8Array(sha1(new Uint8Array(hashingData).buffer));
  const hashInData = data.slice(data.length - 20);
  if (!areBufsEqual(hash, hashInData)) {
    throw new Error("Decrypted data has invalid SHA-1 hash");
  }
  const actualData = data.slice(18, data.length - 20 - 2);

  const packets = parsePackets(actualData);
  return packets;
}

/**
 *
 * @param {Uint8Array<ArrayBuffer>} encryptedData
 * @param {Uint8Array<ArrayBuffer>} keyRaw
 * @param {Uint8Array<ArrayBuffer>} iv
 */
export async function decrypt_aes_cfb(encryptedData, keyRaw, iv) {
  if (keyRaw.length !== 16 && keyRaw.length !== 24 && keyRaw.length !== 32) {
    throw new Error("Invalid key length for AES: " + keyRaw.length);
  }
  if (iv.length !== 16) {
    throw new Error("Invalid IV length for AES-CFB: " + iv.length);
  }
  const key = await crypto.subtle.importKey(
    "raw",
    keyRaw, // 16/24/32 bytes for AES-128/192/256
    { name: "AES-CBC", length: keyRaw.length * 8 },
    false,
    ["encrypt"]
  );

  const oneBlockEncrypt = async (
    /** @type {Uint8Array<ArrayBuffer>} */ blockBytes
  ) => {
    const zeroIV = new Uint8Array(16); // all zeros
    const ct = await crypto.subtle.encrypt(
      { name: "AES-CBC", iv: zeroIV },
      key,
      blockBytes
    );
    return new Uint8Array(ct);
  };

  /** @type {Uint8Array<ArrayBuffer>[]} */
  let out = [];

  let prevCipherBlock = iv;

  for (let offset = 0; offset < encryptedData.length; offset += 16) {
    const block = encryptedData.slice(offset, offset + 16);
    const encPrev = await oneBlockEncrypt(prevCipherBlock);
    const decrypted = new Uint8Array(block.length);
    for (let i = 0; i < block.length; i++) {
      decrypted[i] = block[i] ^ encPrev[i];
    }
    out.push(decrypted);
    prevCipherBlock = block;
  }

  return joinBuffers(...out);
}

/**
 *
 * @param {ReturnType<typeof parseCompressedDataPacket>} packet
 */
async function uncompressDataPacketData(packet) {
  if (packet.compressionAlgoName === "Uncompressed") {
    return packet.data;
  } else if (
    packet.compressionAlgoName === "ZLIB" ||
    packet.compressionAlgoName === "ZIP"
  ) {
    const ds = new DecompressionStream(
      packet.compressionAlgoName === "ZLIB"
        ? "deflate"
        : packet.compressionAlgoName === "ZIP"
        ? "gzip"
        : assertNever(packet.compressionAlgoName)
    );
    const body = new Response(packet.data).body;
    if (!body) {
      throw new Error("DecompressionStream error");
    }
    const decompressed = new Response(body.pipeThrough(ds));
    const ab = await decompressed.arrayBuffer();
    return new Uint8Array(ab);
  } else if (packet.compressionAlgoName === "BZip2") {
    throw new Error("BZip2 decompression not implemented");
  } else {
    assertNever(packet.compressionAlgoName);
  }
}

/**
 *
 * @param {ReturnType<typeof parseCompressedDataPacket>} packet
 */
export async function uncompressDataPacket(packet) {
  const data = await uncompressDataPacketData(packet);
  return parsePackets(data);
}

/**
 * @param {ReturnType<typeof parsePackets>} packets
 * @returns {Promise<ReturnType<typeof parseLiteralDataPacket>>}
 */
export async function get_literal_data_packet(packets) {
  for (const p of packets) {
    if (p.parsedPacket.type === "Literal Data Packet") {
      return p.parsedPacket;
    }
  }
  for (const p of packets) {
    if (p.parsedPacket.type === "Compressed Data Packet") {
      const decompressedPackets = await uncompressDataPacket(p.parsedPacket);
      const literalPacket = await get_literal_data_packet(decompressedPackets);
      return literalPacket;
    }
  }
  throw new Error("No Literal Data Packet found");
}

/**
 * @param {string} signedMessage
 */
export function parseArmoredSignedMessage(signedMessage) {
  const lines = signedMessage.trim().split(/\r?\n/);
  while (lines[0].trim() === "") {
    lines.shift();
  }
  if (lines[0].trim() !== "-----BEGIN PGP SIGNED MESSAGE-----") {
    throw new Error("Invalid signed message format");
  }
  let i = 1;
  if (lines[i].startsWith("Hash: ")) {
    i++;
  }

  // Skip empty line after headers
  if (lines[i].trim() === "") {
    i++;
  }
  const messageLines = [];
  for (; i < lines.length; i++) {
    if (lines[i].startsWith("-----BEGIN PGP SIGNATURE-----")) {
      break;
    }
    let line = lines[i];
    line = line.replace(/( |\t)*$/, "");
    if (line.startsWith("- ")) {
      line = line.slice(2);
    }
    messageLines.push(line);
  }
  const message = messageLines.join("\r\n");
  const signatureLines = [];
  for (; i < lines.length; i++) {
    signatureLines.push(lines[i]);
  }
  const signatureArmored = signatureLines.join("\n");
  return { message, signatureArmored };
}

/**
 * @param {ReturnType<typeof parsePublicOrPrivateKeyPacket>} parsedKeyPacket
 * @param {string | Uint8Array<ArrayBuffer>} message
 * @param {import("./packets.read.mjs").PacketOfType<"signature">} sigPacket
 */
export function verifyCleartextMessageSignature(
  parsedKeyPacket,
  message,
  sigPacket
) {
  const hashingData = getSignatureHashingData({
    salt: sigPacket.salt,
    version: sigPacket.version,
    sigTypeName: sigPacket.sigTypeName,
    hashAlgoName: sigPacket.hashAlgoName,
    pubkeyAlgoName: sigPacket.pubkeyAlgoName,
    sigHashedSubpackets: sigPacket.hashedSubpackets,
    data: [
      typeof message === "string" ? new TextEncoder().encode(message) : message,
    ],
  });

  const hash = getHash(sigPacket.hashAlgoName, hashingData);

  if (
    hash[0] !== sigPacket.lastTwoBytesOfHash[0] ||
    hash[1] !== sigPacket.lastTwoBytesOfHash[1]
  ) {
    throw new Error("Hash mismatch");
  }

  const primaryKeyPacketRepacked =
    parsedKeyPacket.pubkeyAlgoName === "EdDSALegacy"
      ? packPublicKeyPacket({
          type: "public key",
          isSubKey: parsedKeyPacket.isSubKey,
          pubkey: parsedKeyPacket.pubkey,
          pubkeyAlgoName: parsedKeyPacket.pubkeyAlgoName,
          version: parsedKeyPacket.version,
          timestamp: parsedKeyPacket.timestamp,
          oidName: parsedKeyPacket.oidName,
        })
      : parsedKeyPacket.pubkeyAlgoName === "Ed25519"
      ? packPublicKeyPacket({
          type: "public key",
          isSubKey: parsedKeyPacket.isSubKey,
          pubkey: parsedKeyPacket.pubkey,
          pubkeyAlgoName: parsedKeyPacket.pubkeyAlgoName,
          version: parsedKeyPacket.version,
          timestamp: parsedKeyPacket.timestamp,
        })
      : null;

  if (!primaryKeyPacketRepacked) {
    throw new Error(
      "Not implemented private key repacking for non-EdDSALegacy due to types"
    );
  }

  verifySignature(sigPacket, primaryKeyPacketRepacked, hash);
}

/**
 * @param {string} message
 */
export function normalizeCleartextMessage(message) {
  const lines = message.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
  const normalizedLines = lines.map((line) => line.replace(/( |\t)*$/, ""));
  return normalizedLines.join("\r\n");
}

/**
 *
 * @param {string} normalizedMessage
 * @param {import("./packets.read.mjs").PacketOfType<"signature">} sigPacket
 * @param {boolean} isNewFormat
 */
export function packCleartextSignedMessage(
  normalizedMessage,
  sigPacket,
  isNewFormat
) {
  const messageLines = normalizedMessage.split("\r\n");
  if (messageLines.some((line) => line.includes("\n"))) {
    throw new Error("Normalized message contains newline characters");
  }
  if (messageLines.some((line) => line.endsWith(" ") || line.endsWith("\t"))) {
    throw new Error("Normalized message contains trailing whitespace");
  }

  const dashEscapedLines = messageLines.map((line) => {
    if (line.startsWith("-")) {
      return "- " + line;
    }
    return line;
  });

  const msgPart = [
    "-----BEGIN PGP SIGNED MESSAGE-----",
    "Hash: " + sigPacket.hashAlgoName,
    "",
    ...dashEscapedLines,
  ].join("\n");
  const sigPart = packArmored(
    "SIGNATURE",
    addPacketHeader(
      packSignaturePacket(sigPacket),
      "Signature Packet",
      isNewFormat
    )
  );
  return msgPart + "\n" + sigPart;
}

/**
 *
 * @param {{publicKey: Uint8Array<ArrayBuffer>, publicKeyTimestamp: number, signatureCreateTimestamp: number}} param0
 * @param {string} message
 * @param {Uint8Array<ArrayBuffer>} [signature]
 */
export function getCleartextSignedMessageV4(
  { publicKey, publicKeyTimestamp, signatureCreateTimestamp },
  message,
  signature
) {
  const normalizedMessage = normalizeCleartextMessage(message);

  const hashAlgo = "SHA512";

  const primaryPublicKeyPacketBuf = packPublicKeyPacket({
    version: 4,
    pubkeyAlgoName: "EdDSALegacy",
    pubkey: publicKey,
    timestamp: publicKeyTimestamp,
    isSubKey: false,
    oidName: "Ed25519Legacy",
    type: "public key",
  });
  const mainKeyFingerprint = getPublicKeyFingerprint(
    primaryPublicKeyPacketBuf,
    4
  );

  /** @type {ReturnType<typeof parseSignaturePacket>} */
  const sigPacket = {
    type: "signature",
    version: 4,
    lastTwoBytesOfHash: new Uint8Array(2),
    hashAlgoName: hashAlgo,
    pubkeyAlgoName: "EdDSALegacy",
    sigTypeName: "Text Signature",
    hashedSubpackets: [
      {
        isCritical: false,
        typeName: "Issuer Fingerprint",
        version: 4,
        fingerprint: mainKeyFingerprint,
      },
      {
        isCritical: false,
        typeName: "Signature Creation Time",
        timestamp: signatureCreateTimestamp,
      },
    ],
    unhashedSubpackets: [
      {
        isCritical: false,
        typeName: "Issuer Key ID",
        keyid: mainKeyFingerprint.slice(-8),
      },
    ],
    salt: null,
    signature: {
      r: new Uint8Array(0),
      s: new Uint8Array(0),
    },
  };

  const hashingData = getSignatureHashingData({
    salt: null,
    version: sigPacket.version,
    pubkeyAlgoName: sigPacket.pubkeyAlgoName,
    sigHashedSubpackets: sigPacket.hashedSubpackets,
    data: [new TextEncoder().encode(normalizedMessage)],
    hashAlgoName: hashAlgo,
    sigTypeName: "Text Signature",
  });
  const hash = getHash(hashAlgo, hashingData);

  sigPacket.lastTwoBytesOfHash[0] = hash[0];
  sigPacket.lastTwoBytesOfHash[1] = hash[1];

  if (signature) {
    if (signature.length !== 64) {
      throw new Error("Invalid signature length");
    }
    sigPacket.signature.r = new Uint8Array(signature.slice(0, 32));
    sigPacket.signature.s = new Uint8Array(signature.slice(32, 64));
  }

  const msgText = packCleartextSignedMessage(
    normalizedMessage,
    sigPacket,
    false
  );

  return {
    msgText,
    hashToSign: hash,
  };
}
