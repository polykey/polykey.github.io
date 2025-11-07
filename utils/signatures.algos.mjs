import {
  array_to_bigint_LE,
  bigint_to_array_LE,
  joinBuffers,
} from "./bytes.mjs";
import {
  B,
  ge_frombytes,
  ge_tobytes,
  is_zero,
  L,
  negate,
  point_add,
  point_power,
} from "../lib-ed25519/ed25519.mjs";
import { crypto_ops_sc_check, sc_mulsub } from "../lib-multisig/utils.mjs";
import { sha512 } from "../lib-hashes/sha512.mjs";

/**
 *
 * @param {Uint8Array<ArrayBuffer>} pubkey
 * @param {Uint8Array<ArrayBuffer>} signature
 * @param {Uint8Array<ArrayBuffer>} message
 */
export function verifyEd25519Signature(pubkey, signature, message) {
  if (pubkey.length !== 32) {
    throw new Error("Invalid Ed25519 public key length: " + pubkey.length);
  }
  if (signature.length !== 64) {
    throw new Error("Invalid Ed25519 signature length: " + signature.length);
  }

  const pubPoint = ge_frombytes(pubkey);

  const sigR = signature.slice(0, 32);
  const rPoint = ge_frombytes(sigR);

  const challangeHashInput = joinBuffers(sigR, pubkey, message);
  const challangeHash = new Uint8Array(sha512(challangeHashInput.buffer));
  const k = array_to_bigint_LE(challangeHash) % L;

  const R_plus_A_mul_c = point_add(rPoint, point_power(pubPoint, k));

  const sigS = signature.slice(32, 64);
  const sigS_int = array_to_bigint_LE(sigS);
  if (!crypto_ops_sc_check(sigS_int)) {
    throw new Error("Invalid Ed25519 signature scalar S");
  }

  const sigSG = point_power(B, sigS_int);

  return is_zero(point_add(R_plus_A_mul_c, negate(sigSG)));

  /*
  const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
  const der = Buffer.concat([ED25519_SPKI_PREFIX, pubkey]);
  const pubObj = crypto.createPublicKey({
    key: der,
    format: "der",
    type: "spki",
  });

  const msgBuf = typeof message === "string" ? Buffer.from(message) : Buffer.from(message);
  const sigBuf =
    typeof signature === "string" ? Buffer.from(signature, "hex") : Buffer.from(signature);

  // For Ed25519/Ed448 you pass `null` as the algorithm
  return crypto.verify(null, msgBuf, pubObj, sigBuf);
  */
}

/**
 *
 * @param {Uint8Array<ArrayBuffer>} pubkey
 * @param {Uint8Array<ArrayBuffer>} signature
 * @param {Uint8Array<ArrayBuffer>} message
 */
export function verifyEdDSASignature(pubkey, signature, message) {
  return verifyEd25519Signature(pubkey, signature, message);
}

/**
 *
 * @param {Uint8Array<ArrayBuffer>} privkey
 * @param {Uint8Array<ArrayBuffer>} nonceSecret
 * @param {Uint8Array<ArrayBuffer>} message
 */
export function makeEd25519Signature(privkey, nonceSecret, message) {
  if (privkey.length !== 32) {
    throw new Error("Invalid Ed25519 private key length");
  }
  if (nonceSecret.length !== 32) {
    throw new Error("Invalid Ed25519 nonce secret length");
  }

  const pubkey = new Uint8Array(
    ge_tobytes(point_power(B, array_to_bigint_LE(privkey)))
  );

  const rBuf = new Uint8Array(sha512(joinBuffers(nonceSecret, message).buffer));
  const rNum = array_to_bigint_LE(rBuf) % L;

  const R = point_power(B, rNum);
  const Rbuf = new Uint8Array(ge_tobytes(R));

  const kBuf = new Uint8Array(
    sha512(joinBuffers(Rbuf, pubkey, message).buffer)
  );
  const kNum = array_to_bigint_LE(kBuf) % L;

  const s = (rNum + kNum * array_to_bigint_LE(privkey)) % L;
  const sbuf = new Uint8Array(bigint_to_array_LE(s, 32));

  if (sbuf[31] & 0b11100000) {
    throw new Error("Ed25519 signature scalar S is too large");
  }

  return joinBuffers(Rbuf, sbuf);
}
