import { sha512 } from "../lib-hashes/sha512.mjs";
import { array_to_bigint_LE, bigint_to_array_LE } from "../utils/bytes.mjs";
import {
  B,
  ge_frombytes,
  ge_tobytes,
  point_add,
  point_power,
  zero4,
} from "./ed25519.mjs";

/** @typedef {import("./ed25519.types.js").Key} Key */
/**
 * Add two curve points
 * @param {Key} A
 * @param {Key} B
 */
export function addKeys(A, B) {
  const PA = ge_frombytes(A);
  const PB = ge_frombytes(B);
  const R = point_add(PA, PB);
  return ge_tobytes(R);
}

/** @type {Key} */
export const EIGHT_SCALAR = bigint_to_array_LE(8n, 32);

export const ZERO_POINT = ge_tobytes(zero4);

/** @type {Key} */
export const ZERO_SCALAR = bigint_to_array_LE(0n, 32);

/** @type {Key} */
export const ONE_SCALAR = bigint_to_array_LE(1n, 32);

/**
 * does a * P where a is a scalar and P is an arbitrary point
 * @param {Key} P
 * @param {Key} a
 * @returns {Key}
 * */
export function scalarmultKey(P, a) {
  const A = ge_frombytes(P);
  const a_big = array_to_bigint_LE(a);

  const R = point_power(A, a_big);
  return ge_tobytes(R);
}

/**
 * @param {Key} a
 */
export function scalarmultBase(a) {
  const a_big = array_to_bigint_LE(a);
  const R = point_power(B, a_big);
  return ge_tobytes(R);
}

/**
 *
 * @param {Uint8Array<ArrayBuffer>} secret
 */
export function getSecretKeysFromEd25519Secret(secret) {
  const hash = sha512(secret.buffer);
  const secretKey = new Uint8Array(hash.slice(0, 32));
  const secretForSigning = new Uint8Array(hash.slice(32, 64));

  //  Prune the buffer: The lowest three bits of the first octet are
  //    cleared, the highest bit of the last octet is cleared, and the
  //    second highest bit of the last octet is set.
  secretKey[0] &= 0b11111000;
  secretKey[31] &= 0b01111111;
  secretKey[31] |= 0b01000000;
  return [secretKey, secretForSigning];
}
