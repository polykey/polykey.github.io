/** @typedef {import("../lib-ed25519/ed25519.types.js").Key} Key */

import {
  array_to_bigint_LE,
  array_to_hex,
  bigint_to_array_LE,
  joinBuffers,
} from "../utils/bytes.mjs";
import { L } from "../lib-ed25519/ed25519.mjs";
import { signObject, verifySignedObject } from "../utils/ed25519json.mjs";
import { base58decode, base58encode } from "../utils/base58.mjs";
import { KeyMapSet } from "./MultisigWallet.funcs.mjs";
import {
  are_equal,
  isInMainSubgroup,
  key_compare,
  privKeyToPubKey,
  sc_add,
  sc_mul,
} from "./utils.mjs";
import { keccak256_arrays } from "../lib-hashes/keccak.hash_arrays.mjs";
import {
  addKeys,
  ONE_SCALAR,
  scalarmultKey,
  ZERO_POINT,
  ZERO_SCALAR,
} from "../lib-ed25519/utils.mjs";

const _nonces_amount = 2;

const _get_nonces_secrets_for_message = async (
  /** @type {Uint8Array<ArrayBuffer>} */ message,
  /** @type {Key} */ r_secret_base,
  /** @type {Key} */ pubSpendKey
) => {
  if (!r_secret_base) {
    throw new Error("r_secret_base is not set");
  }
  /** @type {import("preact").Key[]} */
  const out = [];

  for (let j = 0; j < _nonces_amount; j++) {
    const n = new Uint8Array(
      await crypto.subtle.digest(
        "SHA-512",
        joinBuffers(new Uint8Array([j]), pubSpendKey, r_secret_base, message)
      )
    );
    const nInt = array_to_bigint_LE(n) % L;
    const nonceSecret = bigint_to_array_LE(nInt, 32);
    out.push(nonceSecret);
  }

  return out;
};

/**
 * @typedef {{type: "nonces", messageHash: string, nonces: string[]}} MultisigNoncesMsg
 */

export const get_nonces_msg_for_message = async (
  /** @type {Uint8Array<ArrayBuffer>} */ messageData,
  /** @type {Key} */ r_secret_base,
  /** @type {Key} */ pubSpendKey,
  /** @type {Key} */ privSpendKey
) => {
  if (!are_equal(pubSpendKey, privKeyToPubKey(privSpendKey))) {
    throw new Error("pubSpendKey does not match privSpendKey");
  }

  const noncesPrivate = await _get_nonces_secrets_for_message(
    messageData,
    r_secret_base,
    pubSpendKey
  );
  const noncesPub = noncesPrivate.map((nk) => privKeyToPubKey(nk));
  const messageHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", messageData)
  );
  if (messageHash.length !== 32) {
    throw new Error("Unexpected message hash length");
  }

  /** @type {MultisigNoncesMsg} */
  const msg = {
    type: "nonces",
    messageHash: base58encode(messageHash),
    nonces: noncesPub.map((nonce) => base58encode(nonce)),
  };
  const signedMsg = signObject(msg, privSpendKey, r_secret_base);
  return JSON.stringify(signedMsg);
};

/**
 * @typedef {{type: "partialsig", messageHash: string, nonce: string, res: string}} MultisigPartialSignatureMsg
 */

export const get_partial_signature = async (
  /** @type {Uint8Array<ArrayBuffer>} */ messageData,
  /** @type {string[]} */ nonceMsgs,
  /** @type {{
   * r_secret_base: Key,
   * pubSpendKey: Key,
   * privSpendKey: Key,
   * m_multisig_pubkey: Key,
   * m_threshold: number,
   * m_signers: Key[],
   * m_multisig_privkeys: Key[],
   * aggregate_part_origins: KeyMapSet
   * }} */ opts
) => {
  const {
    r_secret_base,
    pubSpendKey,
    privSpendKey,
    m_multisig_pubkey,
    m_threshold,
    m_signers,
    m_multisig_privkeys,
    aggregate_part_origins,
  } = opts;

  if (!are_equal(pubSpendKey, privKeyToPubKey(privSpendKey))) {
    throw new Error("pubSpendKey does not match privSpendKey");
  }

  if (nonceMsgs.length !== m_threshold) {
    throw new Error(
      `Expected ${m_threshold} nonce messages, got ${nonceMsgs.length}`
    );
  }
  const expanded_nonce_msgs = nonceMsgs.map((msg, i) => {
    try {
      /** @type {MultisigNoncesMsg & import("../utils/ed25519json.mjs").JSONSignature} */
      const json = JSON.parse(msg);
      const verified = verifySignedObject(json);
      if (verified.type !== "nonces") {
        throw new Error("Not a nonce message");
      }
      const messageHash = base58decode(verified.messageHash);
      if (messageHash.length !== 32) {
        throw new Error("Unexpected message hash length");
      }
      const nonces = verified.nonces.map((n) => base58decode(n));
      if (nonces.length !== _nonces_amount) {
        throw new Error("Unexpected number of nonces in message");
      }
      if (nonces.some((n) => n.length !== 32)) {
        throw new Error("Unexpected nonce length in message");
      }

      for (const nonce of nonces) {
        if (!isInMainSubgroup(nonce)) {
          throw new Error("Invalid nonce: small order point");
        }
        if (are_equal(nonce, ZERO_POINT)) {
          throw new Error("Invalid nonce: zero point");
        }
        if (are_equal(nonce, ZERO_SCALAR)) {
          throw new Error("Invalid nonce: zero scalar");
        }
      }
      const pubkey = base58decode(json.pubkey);
      return {
        pubkey,
        messageHash,
        nonces,
      };
    } catch (error) {
      throw new Error(
        `Failed to parse or verify nonce message #${i}: ${
          error instanceof Error ? error.message : "Error"
        }`
      );
    }
  });
  if (!expanded_nonce_msgs.find((m) => are_equal(m.pubkey, pubSpendKey))) {
    throw new Error("This signer is not found in nonce messages");
  }

  const messageHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", messageData)
  );
  if (
    !expanded_nonce_msgs.every((m) => are_equal(m.messageHash, messageHash))
  ) {
    throw new Error("Message hash mismatch in nonce messages");
  }

  expanded_nonce_msgs
    .map((m) => m.pubkey)
    .forEach((pk, idx, arr) => {
      if (arr.findIndex((p) => are_equal(p, pk)) !== idx) {
        throw new Error("Duplicate pubkey in messages!");
      }
    });

  const signersPublicKeys = expanded_nonce_msgs
    .map((m) => m.pubkey)
    .slice()
    .sort((a, b) => key_compare(a, b));

  {
    let indexToCheckCorrectSorting = 0;
    for (const signerPubKey of signersPublicKeys) {
      const signerIndex = m_signers.findIndex((s) =>
        are_equal(s, signerPubKey)
      );
      if (signerIndex === -1) {
        throw new Error("Unknown signer in nonce messages");
      }
      if (indexToCheckCorrectSorting > signerIndex) {
        throw new Error(
          "Internal error: nonce messages are not sorted correctly"
        );
      }
      indexToCheckCorrectSorting = signerIndex;
    }
  }

  /** @type {Record<string, Uint8Array<ArrayBuffer>[]>} */
  const noncesPerSigner = {};
  for (const msg of expanded_nonce_msgs) {
    const signerKeyHex = array_to_hex(msg.pubkey);
    noncesPerSigner[signerKeyHex] = msg.nonces;
  }

  const myNoncesSecrets = await _get_nonces_secrets_for_message(
    messageData,
    r_secret_base,
    pubSpendKey
  );
  {
    const signerKeyHex = array_to_hex(pubSpendKey);
    for (let i = 0; i < myNoncesSecrets.length; i++) {
      const myNoncePub = privKeyToPubKey(myNoncesSecrets[i]);
      if (!are_equal(myNoncePub, noncesPerSigner[signerKeyHex][i])) {
        throw new Error("Internal error: my nonce public key does not match");
      }
    }
  }

  const b = sc_mul(
    ONE_SCALAR,
    keccak256_arrays(
      signersPublicKeys.flatMap((signerPubKey) => {
        const signerKeyHex = array_to_hex(signerPubKey);
        return noncesPerSigner[signerKeyHex];
      })
    )
  );

  const effectiveNoncesPerSigner = /** @type {Record<string, Key>} */ ({});
  for (const signerPubKey of signersPublicKeys) {
    const signerKeyHex = array_to_hex(signerPubKey);
    const signerNonces = noncesPerSigner[signerKeyHex];
    if (signerNonces.length !== _nonces_amount) {
      throw new Error("Unexpected number of nonces for signer");
    }
    // nonce = n_0 + b*n_1 + ... + b^{m}*n_m
    let nonce_point = ZERO_POINT;
    let coeff_scalar = ONE_SCALAR;
    for (const noncePart of signerNonces) {
      const noncePartWithCoeff = scalarmultKey(noncePart, coeff_scalar);
      nonce_point = addKeys(nonce_point, noncePartWithCoeff);
      coeff_scalar = sc_mul(coeff_scalar, b);
    }
    effectiveNoncesPerSigner[signerKeyHex] = nonce_point;
  }

  const myNonceSecret = (() => {
    let n = ZERO_SCALAR;
    let coeff_scalar = ONE_SCALAR;
    for (const noncePart of myNoncesSecrets) {
      const noncePartInt = array_to_bigint_LE(noncePart) % L;
      n = sc_add(n, sc_mul(bigint_to_array_LE(noncePartInt, 32), coeff_scalar));
      coeff_scalar = sc_mul(coeff_scalar, b);
    }
    return n;
  })();

  if (
    !are_equal(
      privKeyToPubKey(myNonceSecret),
      effectiveNoncesPerSigner[array_to_hex(pubSpendKey)]
    )
  ) {
    throw new Error(
      "Internal error: myNonceSecret does not match effective nonce"
    );
  }

  const effectiveNonce = signersPublicKeys
    .map((signerPubKey) => {
      const signerKeyHex = array_to_hex(signerPubKey);
      return effectiveNoncesPerSigner[signerKeyHex];
    })
    .reduce((acc, val) => addKeys(acc, val), ZERO_POINT);

  const challangeHashInput = joinBuffers(
    effectiveNonce,
    m_multisig_pubkey,
    messageData
  );
  const challangeHash = new Uint8Array(
    await crypto.subtle.digest("SHA-512", challangeHashInput)
  );
  const challenge_int = array_to_bigint_LE(challangeHash) % L;
  const challenge = bigint_to_array_LE(challenge_int, 32);

  const myKnownPublicKeys = m_multisig_privkeys.map((key) =>
    privKeyToPubKey(key)
  );
  {
    // Health-check
    for (const k of myKnownPublicKeys) {
      if (aggregate_part_origins.get(k) === undefined) {
        throw new Error(
          "Internal error: aggregate_part_origins missing entry for known public key"
        );
      }
    }
  }

  /** @type {Key[]} */
  const seenParts = [];
  for (const signer of signersPublicKeys) {
    if (!are_equal(signer, pubSpendKey)) {
      // This is not me

      /** @type {Key[]} */
      const thisSignerKnowsParts = [];

      aggregate_part_origins.forEach((keyPart, signers) => {
        if (signers.find((b) => are_equal(b, signer))) {
          thisSignerKnowsParts.push(keyPart);
        }
      });

      if (thisSignerKnowsParts.length === 0) {
        throw new Error("No key parts found for signer");
      }

      for (const k of thisSignerKnowsParts) {
        if (seenParts.findIndex((p) => are_equal(p, k)) === -1) {
          seenParts.push(k);
        }
      }
    } else {
      // This is me
      const mySecrets = m_multisig_privkeys.filter((k) => {
        const pub = privKeyToPubKey(k);
        return seenParts.findIndex((p) => are_equal(p, pub)) === -1;
      });
      if (mySecrets.length === 0) {
        throw new Error("No unknown key parts found for self");
      }

      let aggregateSecret = ZERO_SCALAR;
      for (const sk of mySecrets) {
        aggregateSecret = sc_add(aggregateSecret, sk);
      }

      const res = sc_add(sc_mul(aggregateSecret, challenge), myNonceSecret);

      /** @type {MultisigPartialSignatureMsg} */
      const msg = {
        type: "partialsig",
        messageHash: base58encode(messageHash),
        nonce: base58encode(effectiveNonce),
        res: base58encode(res),
      };
      const signedMsg = signObject(msg, privSpendKey, r_secret_base);
      return JSON.stringify(signedMsg);
    }
  }

  throw new Error("Internal error: should not reach here");
};

export const combine_partial_signatures = (
  /** @type {Uint8Array<ArrayBuffer>} */ messageHash,
  /** @type {string[]} */ partialSignaturesMsgs,
  /** @type {number} */ m_threshold
) => {
  if (partialSignaturesMsgs.length !== m_threshold) {
    throw new Error(`Expected ${m_threshold} partial signature messages`);
  }
  const partialSignatures = partialSignaturesMsgs.map((msg, i) => {
    try {
      /** @type {MultisigPartialSignatureMsg & import("../utils/ed25519json.mjs").JSONSignature} */
      const json = JSON.parse(msg);
      const verified = verifySignedObject(json);
      if (verified.type !== "partialsig") {
        throw new Error("Not a partial signature message");
      }
      const messageHash = base58decode(verified.messageHash);
      if (messageHash.length !== 32) {
        throw new Error("Unexpected message hash length");
      }
      const nonce = base58decode(verified.nonce);
      if (nonce.length !== 32) {
        throw new Error("Unexpected nonce length");
      }
      const res = base58decode(verified.res);
      if (res.length !== 32) {
        throw new Error("Unexpected res length");
      }
      const pubkey = base58decode(json.pubkey);

      return {
        pubkey,
        messageHash,
        nonce,
        res,
      };
    } catch (error) {
      throw new Error(
        `Failed to parse or verify nonce message #${i}: ${
          error instanceof Error ? error.message : "Error"
        }`
      );
    }
  });

  if (!partialSignatures.every((m) => are_equal(m.messageHash, messageHash))) {
    throw new Error("Message hash mismatch in partial signature messages");
  }
  const noncePublic = partialSignatures[0].nonce;
  if (!partialSignatures.every((m) => are_equal(m.nonce, noncePublic))) {
    throw new Error("Nonce mismatch in partial signature messages");
  }
  {
    if (!isInMainSubgroup(noncePublic)) {
      throw new Error("Invalid nonce: small order point");
    }
    if (are_equal(noncePublic, ZERO_POINT)) {
      throw new Error("Invalid nonce: zero point");
    }
    if (are_equal(noncePublic, ZERO_SCALAR)) {
      throw new Error("Invalid nonce: zero scalar");
    }
  }

  partialSignatures
    .map((m) => m.pubkey)
    .forEach((pk, idx, arr) => {
      if (arr.findIndex((p) => are_equal(p, pk)) !== idx) {
        throw new Error("Duplicate pubkey in messages!");
      }
    });

  const aggregateSignature = partialSignatures
    .map((m) => m.res)
    .reduce((acc, val) => sc_add(acc, val), ZERO_SCALAR);

  return joinBuffers(noncePublic, aggregateSignature);
};
