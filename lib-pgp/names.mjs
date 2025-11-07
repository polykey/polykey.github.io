/**
 * @template {object} T
 * @typedef {T[keyof T]} GetNames
 */

/**
 * @template {object} T
 * @typedef {keyof T} GetIds
 */

/**
 * @template {object} T
 * @param {T} obj
 */
function buildMappers(obj) {
  const nameToId = (/** @type {GetNames<T>} */ name) => {
    const entry = Object.entries(obj).find(([, v]) => v === name);
    if (!entry) {
      throw new Error(`Unknown type: ${name}`);
    }
    const id = /** @type {GetIds<T>} */ (Number(entry[0]));
    return id;
  };

  const idToName = (/** @type {number} */ id) => {
    const name = /** @type {GetNames<T>} */ (obj[/** @type {GetIds<T>} */ (id)]);
    if (!name) {
      throw new Error(`Unknown id: ${id}`);
    }
    return name;
  };

  return /** @type {const} */ ([nameToId, idToName]);
}

export const packetTypesData = /** @type {const} */ ({
  2: "Signature Packet",
  6: "Public Key Packet",
  10: "Marker Packet",
  14: "Public Subkey Packet",
  13: "User ID Packet",
  1: "Public Key Encrypted Session Key Packet",
  18: "Symmetrically Encrypted and Integrity Protected Data Packet",
  3: "Symmetric Key Encrypted Session Key Packet",
  5: "Secret Key Packet",
  7: "Secret Subkey Packet",
  8: "Compressed Data Packet",
  11: "Literal Data Packet",
  4: "One-Pass Signature Packet",
});

/**
 * @typedef {GetIds<typeof packetTypesData>} PacketTypeId
 */

/**
 * @typedef {GetNames<typeof packetTypesData>} PacketTypeName
 */

export const [packetTypeNameToId, packetTypeIdToName] = buildMappers(packetTypesData);

export const sigTypeIdToNameData = /** @type {const} */ ({
  0x00: "Binary Signature",
  0x01: "Text Signature",
  0x02: "Standalone Signature",
  0x10: "Generic Certification Signature",
  0x11: "Persona Certification Signature",
  0x12: "Casual Certification Signature",
  0x13: "Positive Certification Signature",
  0x18: "Subkey Binding Signature",
  0x19: "Primary Key Binding Signature",
  0x1f: "Direct Key Signature",
  0x20: "Key Revocation Signature",
  0x28: "Subkey Revocation Signature",
  0x30: "Certification Revocation Signature",
  0x40: "Timestamp Signature",
  0x50: "Third-Party Confirmation Signature",
  0xff: "Reserved",
});

export const [sigTypeNameToId, sigTypeIdToName] = buildMappers(sigTypeIdToNameData);
/**
 * @typedef {GetNames<typeof sigTypeIdToNameData>} SigTypeName
 * @typedef {GetIds<typeof sigTypeIdToNameData>} SigTypeId
 */

export const oids = {
  Ed25519Legacy: new Uint8Array([0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01]),
  Curve25519Legacy: new Uint8Array([0x2b, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01]),
};

export const pubkeyAlgos = /** @type {const} */ ({
  18: "ECDH",
  22: "EdDSALegacy",
  27: "Ed25519",
  25: "X25519",
  1: "RSA (Encrypt or Sign)",
  // TODO: Add others
});

export const [pubkeyAlgoNameToId, pubkeyAlgoIdToName] = buildMappers(pubkeyAlgos);
/**
 * @typedef {GetNames<typeof pubkeyAlgos>} PubkeyAlgoName
 * @typedef {GetIds<typeof pubkeyAlgos>} PubkeyAlgoId
 */

export const hashAlgos = /** @type {const} */ ({
  2: "SHA1",
  8: "SHA256",
  10: "SHA512",
  // TODO: Add others
});

export const [hashNameToId, hashIdToName] = buildMappers(hashAlgos);
/**
 * @typedef {GetNames<typeof hashAlgos>} HashAlgoName
 * @typedef {GetIds<typeof hashAlgos>} HashAlgoId
 */

export const symmetricAlgos = /** @type {const} */ ({
  0: "Plaintext or unencrypted data",
  1: "IDEA [IDEA]",
  2: "TripleDES (or DES-EDE) [SP800-67] with 168-bit key derived from 192",
  3: "CAST5 with 128-bit key [RFC2144]",
  4: "Blowfish with 128-bit key, 16 rounds [BLOWFISH]",
  5: "Reserved",
  6: "Reserved",
  7: "AES with 128-bit key [AES]",
  8: "AES with 192-bit key",
  9: "AES with 256-bit key",
  10: "Twofish with 256-bit key [TWOFISH]",
  11: "Camellia with 128-bit key [RFC3713]",
  12: "Camellia with 192-bit key",
  13: "Camellia with 256-bit key",
});

export const [symmetricNameToId, symmetricIdToName] = buildMappers(symmetricAlgos);
/**
 * @typedef {GetNames<typeof symmetricAlgos>} SymmetricAlgoName
 * @typedef {GetIds<typeof symmetricAlgos>} SymmetricAlgoId
 */

export const signatureSubPacketTypes = /** @type {const} */ ({
  33: "Issuer Fingerprint",
  2: "Signature Creation Time",
  9: "Key Expiration Time",
  27: "Key Flags",
  11: "Preferred Symmetric Ciphers for v1 SEIPD",
  21: "Preferred Hash Algorithms",
  22: "Preferred Compression Algorithms",
  23: "Key Server Preferences",
  30: "Features",
  16: "Issuer Key ID",
  39: "Preferred AEAD Ciphersuites",
});
export const [signatureSubPacketTypeNameToId, signatureSubPacketTypeIdToName] =
  buildMappers(signatureSubPacketTypes);
/**
 * @typedef {GetNames<typeof signatureSubPacketTypes>} SignatureSubPacketTypeName
 * @typedef {GetIds<typeof signatureSubPacketTypes>} SignatureSubPacketTypeId
 */

export const compressionAlgos = /** @type {const} */ ({
  0: "Uncompressed",
  1: "ZIP",
  2: "ZLIB",
  3: "BZip2",
});
export const [compressionAlgoNameToId, compressionAlgoIdToName] = buildMappers(compressionAlgos);
/**
 * @typedef {GetNames<typeof compressionAlgos>} CompressionAlgoName
 * @typedef {GetIds<typeof compressionAlgos>} CompressionAlgoId
 */
