/**
 * @typedef {Object} SignatureOptions
 * @property {Uint8Array<ArrayBuffer> | null | undefined} [salt]
 * @property {4 | 6} version
 * @property {import("./names.mjs").SigTypeName} sigTypeName
 * @property {Uint8Array<ArrayBuffer>[]} data
 * @property {import("./names.mjs").PubkeyAlgoName} pubkeyAlgoName
 * @property {import("./names.mjs").HashAlgoName} hashAlgoName
 * @property {ReturnType<typeof readSignatureSubPackets>} sigHashedSubpackets
 */

import { areBufsEqual, getPublicKeyFingerprint } from "./utils.mjs";
import {
  parsePublicOrPrivateKeyPacket,
  readSignatureSubPackets,
} from "./packets.read.mjs";
import { hashNameToId, pubkeyAlgoNameToId, sigTypeNameToId } from "./names.mjs";
import {
  verifyEd25519Signature,
  verifyEdDSASignature,
} from "../utils/signatures.algos.mjs";
import { packSignatureSubPackets } from "./packets.pack.mjs";
import { joinBuffers } from "../utils/bytes.mjs";
import { assertNever } from "../utils/assertNever.mjs";

/**
 * @param {SignatureOptions} opts
 */
export function getSignatureHashingData({
  salt,
  version,
  sigTypeName,
  data: dataArray,
  pubkeyAlgoName,
  hashAlgoName,
  sigHashedSubpackets,
}) {
  // https://www.rfc-editor.org/rfc/rfc9580.html#name-computing-signatures
  // https://github.com/gpg/gnupg/blob/ad0c6c33c3d6fe7ff7cc8c2e73d02ead5788e5b3/g10/sig-check.c#L669

  if (version === 4) {
    if (salt && salt.length !== 0) {
      throw new Error("Version 4 signatures should not have salt");
    }
  }

  const pubkeyAlgoId = pubkeyAlgoNameToId(pubkeyAlgoName);
  const hashAlgoId = hashNameToId(hashAlgoName);

  /** @type {Uint8Array<ArrayBuffer>[]} */
  const hashData = [];
  if (salt && salt.length > 0) {
    hashData.push(salt);
  }

  if (sigTypeName === "Positive Certification Signature") {
    // data is user id packet payload, i.e. utf8 string
    if (dataArray.length !== 2) {
      throw new Error(
        "Positive Certification Signature hashing data should contain exactly one item"
      );
    }
    {
      const dataItem = dataArray[0];
      if (version === 4) {
        hashData.push(
          new Uint8Array([
            0x99,
            (dataItem.length >> 8) & 0xff,
            dataItem.length & 0xff,
          ])
        );
      } else if (version === 6) {
        hashData.push(
          new Uint8Array([
            0x9b,
            (dataItem.length >> 24) & 0xff,
            (dataItem.length >> 16) & 0xff,
            (dataItem.length >> 8) & 0xff,
            dataItem.length & 0xff,
          ])
        );
      } else {
        assertNever(version);
      }

      hashData.push(dataItem);
    }
    {
      const data = dataArray[1];

      hashData.push(
        new Uint8Array([
          0xb4,
          (data.length >> 24) & 0xff,
          (data.length >> 16) & 0xff,
          (data.length >> 8) & 0xff,
          data.length & 0xff,
        ])
      );

      hashData.push(data);
    }
  } else if (
    sigTypeName === "Direct Key Signature" ||
    sigTypeName === "Subkey Binding Signature" ||
    sigTypeName === "Primary Key Binding Signature"
  ) {
    for (const dataItem of dataArray) {
      if (version === 4) {
        hashData.push(
          new Uint8Array([
            0x99,
            (dataItem.length >> 8) & 0xff,
            dataItem.length & 0xff,
          ])
        );
      } else if (version === 6) {
        hashData.push(
          new Uint8Array([
            0x9b,
            (dataItem.length >> 24) & 0xff,
            (dataItem.length >> 16) & 0xff,
            (dataItem.length >> 8) & 0xff,
            dataItem.length & 0xff,
          ])
        );
      } else {
        assertNever(version);
      }

      hashData.push(dataItem);
    }
  } else if (sigTypeName === "Text Signature") {
    if (dataArray.length !== 1) {
      throw new Error(
        "Text Signature hashing data should contain exactly one item"
      );
    }
    const dataItem = dataArray[0];
    hashData.push(dataItem);
  } else {
    throw new Error(
      `Signature type not supported for special hashing: ${sigTypeName}`
    );
  }

  // Trailer starts
  /** @type {Uint8Array<ArrayBuffer>[]} */
  const trailerData = [];

  trailerData.push(
    new Uint8Array([
      version,
      sigTypeNameToId(sigTypeName),
      pubkeyAlgoId,
      hashAlgoId,
    ])
  );
  // Packing sub-packets data

  const sigHashedSubpacketsBuf = packSignatureSubPackets(
    sigHashedSubpackets,
    version
  );

  if (version === 4) {
    trailerData.push(
      new Uint8Array([
        (sigHashedSubpacketsBuf.length >> 8) & 0xff,
        sigHashedSubpacketsBuf.length & 0xff,
      ])
    );
  } else if (version === 6) {
    trailerData.push(
      new Uint8Array([
        (sigHashedSubpacketsBuf.length >> 24) & 0xff,
        (sigHashedSubpacketsBuf.length >> 16) & 0xff,
        (sigHashedSubpacketsBuf.length >> 8) & 0xff,
        sigHashedSubpacketsBuf.length & 0xff,
      ])
    );
  } else {
    assertNever(version);
  }
  trailerData.push(sigHashedSubpacketsBuf);

  const trailerHashedDataLen = trailerData.reduce(
    (acc, curr) => acc + curr.length,
    0
  );

  trailerData.push(new Uint8Array([version, 0xff]));

  trailerData.push(
    new Uint8Array([
      (trailerHashedDataLen >> 24) & 0xff,
      (trailerHashedDataLen >> 16) & 0xff,
      (trailerHashedDataLen >> 8) & 0xff,
      trailerHashedDataLen & 0xff,
    ])
  );

  return joinBuffers(...hashData, ...trailerData);
}

/**
 *
 * @param {import("./packets.read.mjs").PacketOfType<"signature">} signature
 * @param {Uint8Array<ArrayBuffer>} publicKeyPacketData
 * @param {Uint8Array<ArrayBuffer>} hashedData
 */
export function verifySignature(signature, publicKeyPacketData, hashedData) {
  const issuerFingerprintSubpacket = signature.hashedSubpackets.find(
    (x) => x.typeName === "Issuer Fingerprint"
  );
  if (!issuerFingerprintSubpacket) {
    throw new Error(
      "Issuer Fingerprint subpacket not found in primary key signature"
    );
  }

  const keyFingerprint = getPublicKeyFingerprint(
    publicKeyPacketData,
    signature.version
  );

  const publicKeyParsed = parsePublicOrPrivateKeyPacket(publicKeyPacketData, {
    isSubKey: false,
    isSecretKey: false,
  });
  if (publicKeyParsed.pubkeyAlgoName !== signature.pubkeyAlgoName) {
    throw new Error(
      `Public key algorithm mismatch between signature and public key: ${signature.pubkeyAlgoName} != ${publicKeyParsed.pubkeyAlgoName}`
    );
  }
  const publicKey = publicKeyParsed.pubkey;

  if (!areBufsEqual(issuerFingerprintSubpacket.fingerprint, keyFingerprint)) {
    throw new Error(
      "Issuer Fingerprint does not match primary key fingerprint"
    );
  }

  if (signature.pubkeyAlgoName === "Ed25519") {
    const ok = verifyEd25519Signature(
      publicKey,
      joinBuffers(signature.signature.r, signature.signature.s),
      hashedData
    );
    if (!ok) {
      throw new Error("Ed25519 signature verification failed");
    }
  } else if (signature.pubkeyAlgoName === "EdDSALegacy") {
    const ok = verifyEdDSASignature(
      publicKey,
      joinBuffers(signature.signature.r, signature.signature.s),
      hashedData
    );
    if (!ok) {
      throw new Error("EdDSALegacy signature verification failed");
    }
  } else {
    throw new Error(
      `Unsupported public key algorithm for signature verification: ${signature.pubkeyAlgoName}`
    );
  }
}
