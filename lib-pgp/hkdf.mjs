// https://www.rfc-editor.org/rfc/rfc5869.html

import { getHash } from "./utils.mjs";

/**
 * https://www.rfc-editor.org/rfc/rfc2104.html
 * @param {Uint8Array<ArrayBuffer>} key
 * @param {Uint8Array<ArrayBuffer>} message
 * @param {'SHA256' } hashName
 */
export function HMACHash(key, message, hashName) {
  const B = 64;
  const ipad = new Uint8Array(B).fill(0x36);
  const opad = new Uint8Array(B).fill(0x5c);
  //  H(K XOR opad, H(K XOR ipad, text))

  const K = new Uint8Array(B).fill(0);
  if (key.length > B) {
    throw new Error("Key length > block size not implemented");
  } else {
    K.set(key);
  }
  for (let i = 0; i < B; i++) {
    ipad[i] ^= K[i];
    opad[i] ^= K[i];
  }
  const innerHash = getHash(hashName, new Uint8Array([...ipad, ...message]));
  const hmac = getHash(hashName, new Uint8Array([...opad, ...innerHash]));
  return hmac;
}

/**
 * @param {Uint8Array<ArrayBuffer>} ikm
 * @param {Uint8Array<ArrayBuffer>} salt
 * @param {Uint8Array<ArrayBuffer>} info
 * @param {'SHA256' } hashName
 * @param {number} length
 */
export function hkdf(ikm, salt, info, hashName, length) {
  const prk = HMACHash(salt, ikm, hashName);

  const N = Math.ceil(length / 32); // 32 bytes for SHA256

  let T = new Uint8Array(0);
  let Tprev = new Uint8Array(0);
  for (let i = 1; i <= N; i++) {
    const Tcurrent = HMACHash(
      prk,
      new Uint8Array([...Tprev, ...info, i]),
      hashName
    );
    T = new Uint8Array([...T, ...Tcurrent]);
    Tprev = Tcurrent;
  }
  return T.slice(0, length);
}
