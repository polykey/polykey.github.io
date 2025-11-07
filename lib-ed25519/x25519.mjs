import { privKeyToPubKey } from "../lib-multisig/utils.mjs";
import { array_to_bigint_LE, bigint_to_array_LE } from "../utils/bytes.mjs";
import { ge_frombytes, ge_tobytes, inverse, p, sqrt } from "./ed25519.mjs";
import { scalarmultKey } from "./utils.mjs";

// https://datatracker.ietf.org/doc/html/rfc7748

/**
 *
 * @param {Uint8Array<ArrayBuffer>} secret
 */
export function x25519secretToScalar(secret) {
  if (secret.length !== 32) {
    throw new Error("X25519 secret key must be 32 bytes");
  }
  const key = new Uint8Array(32);
  key.set(secret.slice(0, 32));

  // Prune the buffer
  key[0] &= 248;
  key[31] &= 127;
  key[31] |= 64;

  return key;
}

/**
 *
 * @param {Uint8Array<ArrayBuffer>} edPoint
 */
export function ed25519pointToX25519point(edPoint) {
  if (edPoint.length !== 32) {
    throw new Error("Ed25519 point must be 32 bytes");
  }
  const edP = ge_frombytes(edPoint);
  const [edX, edY] = edP;
  const u = ((1n + edY) * inverse(1n + p - edY)) % p;
  // const v = (edX * inverse(1n + p - edY)) % p;
  const buf = bigint_to_array_LE(u, 32);
  return new Uint8Array(buf);
}

/**
 *
 * @param {Uint8Array<ArrayBuffer>} xPoint
 * @param {0 | 1} sign
 * @returns {[u: bigint, v: bigint]}
 */
function getUVfromX25519point(xPoint, sign) {
  if (xPoint.length !== 32) {
    throw new Error("X25519 point must be 32 bytes");
  }
  const u = array_to_bigint_LE(xPoint);
  const a =
    (((((u * u) % p) * u) % p) + ((486662n * ((u * u) % p)) % p) + (u % p)) % p;
  if (a === 0n) {
    return [u, 0n];
  }

  let r = sqrt(a);
  if (sign) {
    r = p - r;
  }
  const v = r;
  return [u, v];
}

/**
 *
 * @param {Uint8Array<ArrayBuffer>} xPoint
 * @param {0 | 1} sign
 */
export function x25519pointToEd25519point(xPoint, sign) {
  const [u, v] = getUVfromX25519point(xPoint, sign);

  const c = sqrt(486664n);

  /*
    x =  c * u / v
    y = (u - 1) / (u + 1)   
  */
  const inv_v = inverse(v);
  const edX = (((c * u) % p) * inv_v) % p;

  const u_plus_1 = (u + 1n) % p;
  if (u_plus_1 === 0n) {
    throw new Error(
      "Cannot convert X25519 point to Ed25519 point: division by zero"
    );
  }
  const inv_u_plus_1 = inverse(u_plus_1);
  const u_minus_1 = (u + p - 1n) % p;
  const edY = (u_minus_1 * inv_u_plus_1) % p;

  const edPoint = ge_tobytes([edX, edY]);
  return edPoint;
}
/**
 *
 * @param {Uint8Array<ArrayBuffer>} secret
 * @returns
 */
export function x25519secretToPublicKey(secret) {
  const scalar = x25519secretToScalar(secret);
  const edPub = new Uint8Array(privKeyToPubKey(scalar));
  const x25519Point = ed25519pointToX25519point(edPub);
  return x25519Point;
}

/**
 *
 * @param {Uint8Array<ArrayBuffer>} secretKey
 * @param {Uint8Array<ArrayBuffer>} publicKey
 */
export function x25519sharedSecret(secretKey, publicKey) {
  const scalar = x25519secretToScalar(secretKey);

  const edPub = x25519pointToEd25519point(publicKey, 0);

  const edShared = new Uint8Array(scalarmultKey(edPub, scalar));
  const x25519Shared = ed25519pointToX25519point(edShared);
  return x25519Shared;
}
