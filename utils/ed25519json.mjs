/**
 * @typedef {{pubkey: string, sig: string}} JSONSignature
 */

import { base58decode, base58encode } from "./base58.mjs";
import {
  are_equal,
  isInMainSubgroup,
  privKeyToPubKey,
} from "../lib-multisig/utils.mjs";
import { jsonStableStringify } from "./json-stable-stringify.mjs";
import {
  makeEd25519Signature,
  verifyEdDSASignature,
} from "./signatures.algos.mjs";
import { ZERO_POINT, ZERO_SCALAR } from "../lib-ed25519/utils.mjs";

/**
 * @template {Record<string, any>} T
 * @param {T} obj
 * @param {import("../lib-multisig/utils.mjs").Key} privKey
 * @param {import("../lib-multisig/utils.mjs").Key} nonceSecret
 * @returns {T & JSONSignature}
 */
export function signObject(obj, privKey, nonceSecret) {
  const dataToSign = jsonStableStringify(obj);
  const signature = makeEd25519Signature(
    new Uint8Array(privKey),
    new Uint8Array(nonceSecret),
    new TextEncoder().encode(dataToSign)
  );
  const pubkey = privKeyToPubKey(new Uint8Array(privKey));
  return {
    ...obj,
    pubkey: base58encode(pubkey),
    sig: base58encode(signature),
  };
}

/**
 * @template {Record<Exclude<string, 'sig' | 'pubkey'>, any>} T
 * @param {T  & JSONSignature} objWithSig
 * @returns {Omit<T&JSONSignature, 'sig' | 'pubkey'>}
 */
export function verifySignedObject(objWithSig) {
  const { pubkey: pubkeyB58, sig: signatureB58, ...obj } = objWithSig;
  const dataToVerify = jsonStableStringify(obj);
  const pubkey = base58decode(pubkeyB58);

  if (!isInMainSubgroup(pubkey)) {
    throw new Error("Invalid pubkey: small order point");
  }
  if (are_equal(pubkey, ZERO_POINT)) {
    throw new Error("Invalid pubkey: zero point");
  }
  if (are_equal(pubkey, ZERO_SCALAR)) {
    throw new Error("Invalid pubkey: zero scalar");
  }

  const signature = base58decode(signatureB58);
  const isValid = verifyEdDSASignature(
    new Uint8Array(pubkey),
    new Uint8Array(signature),
    new TextEncoder().encode(dataToVerify)
  );
  if (!isValid) {
    throw new Error("Invalid signature for signed object");
  }
  return obj;
}
