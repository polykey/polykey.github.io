import {
  packetTypeIdToName,
  packetTypeNameToId,
  sigTypeIdToName,
} from "./names.mjs";
import { sha1 } from "../lib-hashes/sha1.mjs";
import { sha256 } from "../lib-hashes/sha256.mjs";
import { sha512 } from "../lib-hashes/sha512.mjs";
import { array_to_bigint_BE, bigint_to_array_BE } from "../utils/bytes.mjs";

/**
 * @param {Uint8Array<ArrayBuffer>} buf
 */
export function readMpi(buf) {
  if (buf.length < 2) {
    throw new Error("Buffer too short to be a valid MPI");
  }

  const bitLength = (buf[0] << 8) | buf[1];
  const byteLength = Math.floor((bitLength + 7) / 8);
  if (buf.length < 2 + byteLength) {
    throw new Error("Buffer too short for indicated MPI length");
  }
  if (bitLength > 0) {
    const firstByte = buf[2];
    const usedBits = bitLength % 8 || 8;

    if (firstByte >> usedBits !== 0) {
      throw new Error("Invalid MPI: unused bits in first byte are set");
    }
    if (firstByte >> (usedBits - 1) === 0) {
      throw new Error("Invalid MPI: first byte's highest used bit is not set");
    }
  }
  const valueBuf = buf.slice(2, 2 + byteLength);
  const restBuf = buf.slice(2 + byteLength);
  const value = array_to_bigint_BE(valueBuf);
  return /** @type const */ ([value, restBuf]);
}

/**
 * @param {bigint} value
 */
export function encodeMpi(value) {
  if (value < 0n) {
    throw new Error("Cannot encode negative values as MPI");
  }
  const valueBuf = bigint_to_array_BE(value);
  let bitLength = valueBuf.length * 8;
  if (valueBuf.length > 0) {
    const firstByte = valueBuf[0];
    let leadingZeros = 0;
    for (let bit = 7; bit >= 0; bit--) {
      if ((firstByte & (1 << bit)) === 0) {
        leadingZeros++;
      } else {
        break;
      }
    }
    bitLength -= leadingZeros;
  }
  const mpiBuf = new Uint8Array(2 + valueBuf.length);
  mpiBuf[0] = (bitLength >> 8) & 0xff;
  mpiBuf[1] = bitLength & 0xff;
  mpiBuf.set(valueBuf, 2);
  return mpiBuf;
}
/**
 * @param {Uint8Array<ArrayBuffer>} buf
 */
export function readMpiData(buf) {
  // TODO: Add parameter to expect specific byte length
  // https://www.rfc-editor.org/rfc/rfc9580.html#name-using-mpis-to-encode-other-

  if (buf.length < 2) {
    throw new Error("Buffer too short to be a valid MPI");
  }
  const bitLength = (buf[0] << 8) | buf[1];

  const byteLength = Math.floor((bitLength + 7) / 8);

  if (buf.length < 2 + byteLength) {
    throw new Error("Buffer too short for indicated MPI length");
  }

  const r = bitLength % 8;
  if (bitLength > 0 && r !== 0) {
    1;
  }
  const valueBuf = buf.slice(2, 2 + byteLength);
  const restBuf = buf.slice(2 + byteLength);
  return [valueBuf, restBuf];
}

/**
 * @param {Uint8Array<ArrayBuffer>} valueBufOriginal
 */
export function packMpiData(valueBufOriginal) {
  let valueBuf = valueBufOriginal;

  // TODO: Strip leading zeros
  // https://www.rfc-editor.org/rfc/rfc9580.html#name-using-mpis-to-encode-other-

  let bitLength = valueBuf.length * 8;
  const mpiBuf = new Uint8Array(2 + valueBuf.length);
  if (valueBuf.length > 0) {
    const firstByte = valueBuf[0];
    let leadingZeros = 0;
    for (let bit = 7; bit >= 0; bit--) {
      if ((firstByte & (1 << bit)) === 0) {
        leadingZeros++;
      } else {
        break;
      }
    }
    bitLength -= leadingZeros;
  }
  mpiBuf[0] = (bitLength >> 8) & 0xff;
  mpiBuf[1] = bitLength & 0xff;
  mpiBuf.set(valueBuf, 2);
  return mpiBuf;
}

const possibleArmorTypes = /** @type {const} */ ([
  "MESSAGE",
  "PUBLIC KEY BLOCK",
  "PRIVATE KEY BLOCK",
  "SIGNATURE",
]);

/**
 * @param {Uint8Array<ArrayBuffer>} octets
 */
export function crc_octets(octets) {
  const CRC24_INIT = 0xb704ce;
  const CRC24_GENERATOR = 0x864cfb;

  let crc = CRC24_INIT;
  let len = octets.length;

  for (let j = 0; j < len; j++) {
    crc ^= octets[j] << 16;
    for (let i = 0; i < 8; i++) {
      crc <<= 1;
      if (crc & 0x1000000) {
        crc &= 0xffffff; /* Clear bit 25 to avoid overflow */
        crc ^= CRC24_GENERATOR;
      }
    }
  }
  const total = crc & 0xffffff;
  return new Uint8Array([
    (total >> 16) & 0xff,
    (total >> 8) & 0xff,
    total & 0xff,
  ]);
}

/**
 * @param {string} armoredStr
 */
export function parseArmored(armoredStr) {
  const str = armoredStr.replace(/\r\n/g, "\n").trim();
  const headerMatch = str.match(/^-----BEGIN PGP (.+?)-----\n/);
  const footerMatch = str.match(/\n-----END PGP (.+?)-----$/);
  if (!headerMatch || !footerMatch) {
    throw new Error("Invalid armored format: missing header or footer");
  }
  const headerType = headerMatch[1];
  const footerType = footerMatch[1];
  if (headerType !== footerType) {
    throw new Error(
      "Invalid armored format: header and footer types do not match"
    );
  }

  /** @type {string[] } */
  const lines = [];

  /** @type {Record<string, string> } */
  const headers = {};

  let isDoneHeaders = false;
  for (const line of str.split("\n").slice(1, -1)) {
    if (line.includes(": ")) {
      if (isDoneHeaders) {
        throw new Error("Invalid armored format: headers must be at the top");
      }
      const [key, value] = line.split(": ");
      headers[key] = value;
    } else {
      isDoneHeaders = true;
      lines.push(line);
    }
  }
  if (lines.length === 0) {
    throw new Error("Invalid armored format: no content found");
  }

  let crcObserved = "";
  let isCrcOk = /** @type {boolean | null} */ (null);
  if (lines[lines.length - 1].startsWith("=")) {
    const line = lines.pop(); // Remove checksum line if present
    if (!line) {
      throw new Error("Unreachable");
    }
    crcObserved = line.slice(1);
  }

  const base64Content = lines.join("");

  const binaryData = Uint8Array.from(atob(base64Content), (c) =>
    c.charCodeAt(0)
  );

  if (crcObserved) {
    const crcCalculated = crc_octets(binaryData);
    const crcObservedValue = Uint8Array.from(atob(crcObserved), (c) =>
      c.charCodeAt(0)
    );
    if (!areBufsEqual(crcCalculated, crcObservedValue)) {
      isCrcOk = false;
    } else {
      isCrcOk = true;
    }
  }

  const type = possibleArmorTypes.find((t) => t === headerType);
  if (!type) {
    throw new Error(`Unknown armored type: ${headerType}`);
  }
  return {
    type,
    data: binaryData,
    headers,
    isCrcOk,
  };
}

/**
 *
 * @param {string} str
 */
function chunks64(str) {
  const chunks = [];
  for (let i = 0; i < str.length; i += 64) {
    chunks.push(str.slice(i, i + 64));
  }
  return chunks;
}
/**
 *
 * @param {(typeof possibleArmorTypes)[number]} type
 * @param {Uint8Array<ArrayBuffer>} data
 * @param {Record<string, string>} headers
 */
export function packArmored(type, data, headers = {}) {
  const base64Content = btoa(String.fromCharCode(...data));
  const headerLines = Object.entries(headers).map(
    ([key, value]) => `${key}: ${value}`
  );
  const contentLines = chunks64(base64Content);
  const crc = crc_octets(data);
  const crcBase64 = btoa(String.fromCharCode(...crc));
  const allLines = [
    `-----BEGIN PGP ${type}-----`,
    ...headerLines,
    "",
    ...contentLines,
    `=${crcBase64}`,
    `-----END PGP ${type}-----`,
  ];
  return allLines.join("\n") + "\n";
}

/**
 * @param {Uint8Array<ArrayBuffer>} buf
 */
export function readOid(buf) {
  if (buf.length < 1) {
    throw new Error("Buffer too short to be a valid OID");
  }
  const len = buf[0];
  if (buf.length < 1 + len) {
    throw new Error("Buffer too short for indicated OID length");
  }
  if (len === 0) {
    throw new Error("Invalid OID: length is zero");
  }
  if (len === 0xff) {
    throw new Error("Invalid OID: length is 255");
  }
  const oidBuf = buf.slice(1, 1 + len);
  const restBuf = buf.slice(1 + len);
  return [oidBuf, restBuf];
}

/**
 * @param {Uint8Array<ArrayBuffer>} a
 * @param {Uint8Array<ArrayBuffer>} b
 */
export function areBufsEqual(a, b) {
  if (a.length !== b.length) {
    return false;
  }
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) {
      return false;
    }
  }
  return true;
}

/**
 *
 * @param {import("./names.mjs").HashAlgoName} hashAlgoName
 * @param {Uint8Array<ArrayBuffer>} data
 */
export function getHash(hashAlgoName, data) {
  // https://www.rfc-editor.org/rfc/rfc9580.html#hash-algorithms-registry
  if (hashAlgoName === "SHA256") {
    // SHA256
    return new Uint8Array(sha256(data.buffer));
  } else if (hashAlgoName === "SHA1") {
    // SHA1
    return new Uint8Array(sha1(data.buffer));
  } else if (hashAlgoName === "SHA512") {
    // SHA512
    return new Uint8Array(sha512(data.buffer));
  } else {
    throw new Error(`Unsupported hash algorithm ID: ${hashAlgoName}`);
  }
}

/**
 *
 * @param {Uint8Array<ArrayBuffer>} pubkeyPackedData
 * @param {number} version
 */
export function getPublicKeyFingerprint(pubkeyPackedData, version) {
  if (version === 4) {
    // https://www.rfc-editor.org/rfc/rfc9580.html#v4-key-id-fingerprint
    const fingerprint = sha1(
      new Uint8Array([
        0x99,
        pubkeyPackedData.length >> 8,
        pubkeyPackedData.length & 0xff,
        ...pubkeyPackedData,
      ]).buffer
    );
    return new Uint8Array(fingerprint);
  } else if (version === 6) {
    // https://www.rfc-editor.org/rfc/rfc9580.html#section-5.5.4.3
    const fingerprint = sha256(
      new Uint8Array([
        0x9b,
        pubkeyPackedData.length >> 24,
        (pubkeyPackedData.length >> 16) & 0xff,
        (pubkeyPackedData.length >> 8) & 0xff,
        pubkeyPackedData.length & 0xff,
        ...pubkeyPackedData,
      ]).buffer
    );
    return new Uint8Array(fingerprint);
  } else {
    throw new Error(
      `Unsupported Public-Key Packet version for fingerprint: ${version}`
    );
  }
}

/**
 * @param {Uint8Array<ArrayBuffer>} pointX
 * @param {number} oBits
 * @param {Uint8Array<ArrayBuffer>} Param
 */
export function kdf(pointX, oBits, Param) {
  const ZB = pointX;

  const MB = sha256(
    new Uint8Array([0x00, 0x00, 0x00, 0x01, ...ZB, ...Param]).buffer
  );
  if (oBits % 8 !== 0) {
    throw new Error("LOL bits");
  }
  return new Uint8Array(MB.slice(0, oBits / 8));
}
