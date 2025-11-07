import {
  compressionAlgoNameToId,
  hashNameToId,
  symmetricNameToId,
} from "./names.mjs";
import {
  addPacketHeader,
  packPackets,
  packPublicKeyPacket,
  packSignaturePacket,
  packSignatureSubPacket,
  packUserIdPacket,
} from "./packets.pack.mjs";
import { parseSignaturePacket } from "./packets.read.mjs";
import { makeEd25519Signature } from "../utils/signatures.algos.mjs";
import { getSignatureHashingData } from "./signatures.mjs";
import { parseTransferablePublicKey } from "./transferrablePublicKey.parse.mjs";
import { getHash, getPublicKeyFingerprint } from "./utils.mjs";
import { getSecretKeysFromEd25519Secret } from "../lib-ed25519/utils.mjs";
import { joinBuffers } from "../utils/bytes.mjs";

/**
  @typedef {{
   publicKey: Uint8Array<ArrayBuffer>,
   x25519publicKey: Uint8Array<ArrayBuffer>,
   name: string,
   email: string,
   startDate: Date,
   endDate: Date,
   v: 1
  }} PgpCertificateParams
 */

/**
 *
 * @param {PgpCertificateParams} params
 * @param {{r: Uint8Array<ArrayBuffer>, s: Uint8Array<ArrayBuffer>}[]} [signatures]
 */
export function getPublicKeyExport(params, signatures) {
  return getCertificateExport(params, signatures);
}

/**
 *
 * @param {PgpCertificateParams} params
 * @param {PrivateKeyExportParams} privateKeys
 */
export function getPrivateKeyExport(params, privateKeys) {
  return getCertificateExport(params, privateKeys);
}

/**
 *
 * @param {Uint8Array<ArrayBuffer>} x25519publicKey
 * @param {number} createTimestamp
 */
export function getSubkeyPublicPacketData(x25519publicKey, createTimestamp) {
  return /** @type {const} */ ({
    isSubKey: true,
    kdfParams: {
      hashName: "SHA256",
      symmetricAlgoName: "AES with 128-bit key [AES]",
    },
    oidName: "Curve25519Legacy",
    pubkey: new Uint8Array(x25519publicKey),
    pubkeyAlgoName: "ECDH",
    timestamp: createTimestamp,
    type: "public key",
    version: 4,
  });
}

/**
 * @typedef {({
 *      privateKey: Uint8Array<ArrayBuffer>,
 *      privateKeySecretNonce: Uint8Array<ArrayBuffer>,
 *      x25519privateKey: Uint8Array<ArrayBuffer>
 * })} PrivateKeyExportParams
 */
/**
 *
 * @param {PgpCertificateParams} params
 * @param {(
 *     {r: Uint8Array<ArrayBuffer>, s: Uint8Array<ArrayBuffer>}[] |
 *     PrivateKeyExportParams
 * )} [signaturesOrKeys]
 */
export function getCertificateExport(
  { publicKey, x25519publicKey, name, email, startDate, endDate, v },
  signaturesOrKeys
) {
  if (v !== 1) {
    throw new Error("Unsupported version for exporting messages for signing");
  }

  const signatures =
    signaturesOrKeys && Array.isArray(signaturesOrKeys)
      ? signaturesOrKeys
      : null;
  const privateKeys =
    signaturesOrKeys && !Array.isArray(signaturesOrKeys)
      ? signaturesOrKeys
      : null;

  if (signatures && signatures.length !== 2) {
    throw new Error("Signatures array must contain exactly two signatures");
  }

  if (publicKey.length !== 32) {
    throw new Error("Invalid Ed25519 public key length");
  }
  const createTimestamp = Math.floor(startDate.getTime() / 1000);

  /*
  const ecdh_add_for_uniquness_private = new Uint8Array(sha256(publicKey.buffer));
  const ecdh_add_for_uniquness_public = privKeyToPubKey(ecdh_add_for_uniquness_private);
  const ecdh_public = addKeys(ecdh_add_for_uniquness_public, publicKey);
*/
  const primaryPublicKeyPacketBuf = packPublicKeyPacket({
    version: 4,
    pubkeyAlgoName: "EdDSALegacy",
    pubkey: publicKey,
    timestamp: createTimestamp,
    isSubKey: false,
    oidName: "Ed25519Legacy",
    type: "public key",
  });

  const primaryKeyPacketBuf = !privateKeys
    ? primaryPublicKeyPacketBuf
    : packPublicKeyPacket({
        version: 4,
        pubkeyAlgoName: "EdDSALegacy",
        pubkey: publicKey,
        timestamp: createTimestamp,
        isSubKey: false,
        oidName: "Ed25519Legacy",
        secretkey: privateKeys.privateKey,
        type: "secret key",
      });

  const userIdpacketBuf = packUserIdPacket({
    text: email ? `${name} <${email}>` : name,
  });

  const mainKeyFingerprint = getPublicKeyFingerprint(
    primaryPublicKeyPacketBuf,
    4
  );

  const mainKeyKeyId = mainKeyFingerprint.slice(-8);

  const expirationTime = Math.floor(endDate.getTime() / 1000) - createTimestamp;

  /** @type {ReturnType<typeof parseSignaturePacket >} */
  const signaturePacket = {
    hashAlgoName: "SHA256",
    hashedSubpackets: [
      {
        isCritical: false,
        typeName: "Issuer Fingerprint",
        fingerprint: mainKeyFingerprint,
        version: 4,
      },
      {
        isCritical: false,
        typeName: "Signature Creation Time",
        timestamp: createTimestamp,
      },
      {
        isCritical: false,
        typeName: "Key Flags",
        data: new Uint8Array([
          // https://www.rfc-editor.org/rfc/rfc9580.html#key-flags
          0x01 + // This key may be used to make User ID certifications
            0x02 + // This key may be used to sign data
            0x04 + // This key may be used to encrypt communications.
            0x10, //The private component of this key may have been split by a secret-sharing mechanism.
        ]),
      },
      {
        isCritical: false,
        typeName: "Key Expiration Time",
        timestamp: expirationTime,
      },
      {
        isCritical: false,
        typeName: "Preferred Symmetric Ciphers for v1 SEIPD",
        data: new Uint8Array([
          symmetricNameToId("AES with 256-bit key"),
          symmetricNameToId("AES with 192-bit key"),
          symmetricNameToId("AES with 128-bit key [AES]"),
        ]),
      },
      {
        isCritical: false,
        typeName: "Preferred Hash Algorithms",
        data: new Uint8Array([hashNameToId("SHA512"), hashNameToId("SHA256")]),
      },
      {
        isCritical: false,
        typeName: "Preferred Compression Algorithms",
        data: new Uint8Array([compressionAlgoNameToId("Uncompressed")]),
      },
      {
        isCritical: false,
        typeName: "Features",
        data: new Uint8Array([
          // Version 1 Symmetrically Encrypted and Integrity Protected Data packet
          0x01,
        ]),
      },
      {
        isCritical: false,
        typeName: "Key Server Preferences",
        data: new Uint8Array([
          0x80, // No-modify
        ]),
      },
    ],
    lastTwoBytesOfHash: new Uint8Array([0, 0]), // Placeholder, will add later
    pubkeyAlgoName: "EdDSALegacy",
    salt: null,
    sigTypeName: "Positive Certification Signature",
    signature: {
      r: signatures ? signatures[0].r : new Uint8Array(0),
      s: signatures ? signatures[0].s : new Uint8Array(0),
    },
    type: "signature",
    version: 4,
    unhashedSubpackets: [
      {
        isCritical: false,
        typeName: "Issuer Key ID",
        keyid: mainKeyKeyId,
      },
    ],
  };
  const hashInputMainKey = getSignatureHashingData({
    salt: signaturePacket.salt,
    version: signaturePacket.version,
    sigTypeName: signaturePacket.sigTypeName,
    data: [primaryPublicKeyPacketBuf, userIdpacketBuf],
    pubkeyAlgoName: signaturePacket.pubkeyAlgoName,
    hashAlgoName: signaturePacket.hashAlgoName,
    sigHashedSubpackets: signaturePacket.hashedSubpackets,
  });
  const hashMainKey = getHash(signaturePacket.hashAlgoName, hashInputMainKey);
  signaturePacket.lastTwoBytesOfHash[0] = hashMainKey[0];
  signaturePacket.lastTwoBytesOfHash[1] = hashMainKey[1];

  if (privateKeys) {
    const [privateKey, privateKeySecretNonce] = getSecretKeysFromEd25519Secret(
      privateKeys.privateKey
    );

    const sig = makeEd25519Signature(
      privateKey,
      privateKeySecretNonce,
      hashMainKey
    );
    const r = new Uint8Array(sig.slice(0, 32));
    const s = new Uint8Array(sig.slice(32, 64));
    signaturePacket.signature.r = r;
    signaturePacket.signature.s = s;
  }

  const subkeyPublicPacketBuf = packPublicKeyPacket(
    getSubkeyPublicPacketData(x25519publicKey, createTimestamp)
  );
  const subkeyPacketBuf = !privateKeys
    ? subkeyPublicPacketBuf
    : packPublicKeyPacket({
        isSubKey: true,
        kdfParams: {
          hashName: "SHA256",
          symmetricAlgoName: "AES with 128-bit key [AES]",
        },
        oidName: "Curve25519Legacy",
        pubkey: new Uint8Array(x25519publicKey),
        pubkeyAlgoName: "ECDH",
        timestamp: createTimestamp,
        type: "secret key",
        secretkey: privateKeys.x25519privateKey,
        version: 4,
      });

  /** @type {ReturnType<typeof parseSignaturePacket >} */
  const subkeySignaturePacket = {
    hashAlgoName: "SHA256",
    hashedSubpackets: [
      {
        isCritical: false,
        typeName: "Issuer Fingerprint",
        fingerprint: mainKeyFingerprint,
        version: 4,
      },
      {
        isCritical: false,
        typeName: "Signature Creation Time",
        timestamp: createTimestamp,
      },
      {
        isCritical: false,
        typeName: "Key Flags",
        data: new Uint8Array([
          // https://www.rfc-editor.org/rfc/rfc9580.html#key-flags
          0x04 + // This key may be used to encrypt communications.
            0x08, // This key may be used to encrypt storage.
        ]),
      },
      {
        isCritical: false,
        typeName: "Key Expiration Time",
        timestamp: expirationTime,
      },
    ],
    lastTwoBytesOfHash: new Uint8Array([0, 0]), // Placeholder, will add later
    pubkeyAlgoName: "EdDSALegacy",
    salt: null,
    sigTypeName: "Subkey Binding Signature",
    signature: {
      r: signatures ? signatures[1].r : new Uint8Array(0),
      s: signatures ? signatures[1].s : new Uint8Array(0),
    },
    type: "signature",
    unhashedSubpackets: [
      {
        isCritical: false,
        typeName: "Issuer Key ID",
        keyid: mainKeyKeyId,
      },
    ],
    version: 4,
  };

  const hashInputSecondKey = getSignatureHashingData({
    salt: subkeySignaturePacket.salt,
    version: subkeySignaturePacket.version,
    sigTypeName: subkeySignaturePacket.sigTypeName,
    data: [primaryPublicKeyPacketBuf, subkeyPublicPacketBuf],
    pubkeyAlgoName: subkeySignaturePacket.pubkeyAlgoName,
    hashAlgoName: subkeySignaturePacket.hashAlgoName,
    sigHashedSubpackets: subkeySignaturePacket.hashedSubpackets,
  });
  const hashSecondKey = getHash(
    subkeySignaturePacket.hashAlgoName,
    hashInputSecondKey
  );
  subkeySignaturePacket.lastTwoBytesOfHash[0] = hashSecondKey[0];
  subkeySignaturePacket.lastTwoBytesOfHash[1] = hashSecondKey[1];

  if (privateKeys) {
    const [privateKey, privateKeySecretNonce] = getSecretKeysFromEd25519Secret(
      privateKeys.privateKey
    );
    const sig = makeEd25519Signature(
      privateKey,
      privateKeySecretNonce,
      hashSecondKey
    );
    const r = new Uint8Array(sig.slice(0, 32));
    const s = new Uint8Array(sig.slice(32, 64));
    subkeySignaturePacket.signature.r = r;
    subkeySignaturePacket.signature.s = s;
  }

  const exportData = joinBuffers(
    addPacketHeader(
      primaryKeyPacketBuf,
      !privateKeys ? "Public Key Packet" : "Secret Key Packet",
      false
    ),
    addPacketHeader(userIdpacketBuf, "User ID Packet", false),
    addPacketHeader(
      packSignaturePacket(signaturePacket),
      "Signature Packet",
      false
    ),
    addPacketHeader(
      subkeyPacketBuf,
      !privateKeys ? "Public Subkey Packet" : "Secret Subkey Packet",
      false
    ),
    addPacketHeader(
      packSignaturePacket(subkeySignaturePacket),
      "Signature Packet",
      false
    )
  );

  if (signatures) {
    // Verify that signatures are valid
    parseTransferablePublicKey(exportData);
  }

  return {
    certBinaryData: exportData,
    signMessagesData: [hashMainKey, hashSecondKey],
  };
}
