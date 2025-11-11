/** @typedef {import("../lib-ed25519/ed25519.types.js").Key} Key */

import { signObject, verifySignedObject } from "../utils/ed25519json.mjs";
import {
  ed25519pointToX25519point,
  x25519pointToEd25519point,
} from "../lib-ed25519/x25519.mjs";
import { base58decode, base58encode } from "../utils/base58.mjs";
import { KeyMapSet } from "./MultisigWallet.funcs.mjs";
import {
  are_equal,
  combinations_count,
  isInMainSubgroup,
  key_compare,
  privKeyToPubKey,
} from "./utils.mjs";
import {
  addKeys,
  scalarmultKey,
  ZERO_POINT,
  ZERO_SCALAR,
} from "../lib-ed25519/utils.mjs";

/**
 * Data is in ed25519 format
 * @typedef {{type: "x25519", emphemeralKey: string, derivedSecrets: string[], origins: string[]}} MultisigX25519DerivedSecretsMsg
 */

export const x25519_get_derived_partial_secrets = (
  /** @type {Uint8Array<ArrayBuffer>} */ x25519_emphemeral_publickey,
  /** @type {{
   *    m_multisig_privkeys: Key[],
   *    aggregate_part_origins: KeyMapSet,
   *    privSpendKey: Key,
   *    r_secret_base: Key,
  }} */ opts
) => {
  const ed25519_emphemeral_publickey = x25519pointToEd25519point(
    x25519_emphemeral_publickey,
    0
  );

  if (!isInMainSubgroup(ed25519_emphemeral_publickey)) {
    throw new Error("Invalid emphemeral public key: small order point");
  }
  if (are_equal(ed25519_emphemeral_publickey, ZERO_POINT)) {
    throw new Error("Invalid signing public key: zero point");
  }
  if (are_equal(ed25519_emphemeral_publickey, ZERO_SCALAR)) {
    throw new Error("Invalid signing public key: zero scalar");
  }

  const origins = opts.m_multisig_privkeys
    .map((priv) => privKeyToPubKey(priv))
    .map((pub) => base58encode(pub));

  const derivedSecrets = opts.m_multisig_privkeys.map((priv) => {
    const derivedSecret = scalarmultKey(ed25519_emphemeral_publickey, priv);
    return base58encode(derivedSecret);
  });

  /** @type {MultisigX25519DerivedSecretsMsg} */
  const msg = {
    type: "x25519",
    emphemeralKey: base58encode(ed25519_emphemeral_publickey),
    derivedSecrets: derivedSecrets,
    origins: origins,
  };

  const signedMsg = signObject(msg, opts.privSpendKey, opts.r_secret_base);
  return JSON.stringify(signedMsg);
};

export const x25519_join_derived_secrets = (
  /** @type {string[]} */ partial_derived_secrets,
  /** @type {Key[]} */ allSigners,
  /** @type {Key[]} */ expectedPieces,
  /** @type {number} */ threshold
) => {
  const msgParsed = partial_derived_secrets.map((msg) => {
    /** @type {import("./MultisigWallet.x25519.mjs").MultisigX25519DerivedSecretsMsg & import("../utils/ed25519json.mjs").JSONSignature} */
    const json = JSON.parse(msg);
    const parsed = verifySignedObject(json);

    if (typeof parsed !== "object") {
      throw new Error("partial_derived_secrets element is not an object");
    }
    if (parsed.type !== "x25519") {
      throw new Error("partial_derived_secrets element has wrong type");
    }
    if (!Array.isArray(parsed.origins)) {
      throw new Error("partial_derived_secrets element has invalid origins");
    }
    if (!Array.isArray(parsed.derivedSecrets)) {
      throw new Error(
        "partial_derived_secrets element has invalid derivedSecrets"
      );
    }
    if (parsed.origins.length !== parsed.derivedSecrets.length) {
      throw new Error(
        "partial_derived_secrets element has mismatched origins and derivedSecrets lengths"
      );
    }
    const origins = parsed.origins.map((o) => base58decode(o));
    if (!origins.every((o) => o.length === 32)) {
      throw new Error(
        "partial_derived_secrets element has invalid origin length"
      );
    }
    const derivedSecrets = parsed.derivedSecrets.map((ds) => base58decode(ds));
    if (!derivedSecrets.every((ds) => ds.length === 32)) {
      throw new Error(
        "partial_derived_secrets element has invalid derivedSecret length"
      );
    }
    for (const ds of derivedSecrets) {
      if (!isInMainSubgroup(ds)) {
        throw new Error("Invalid derived secret: small order point");
      }
      if (are_equal(ds, ZERO_POINT)) {
        throw new Error("Invalid derived secret: zero point");
      }
      if (are_equal(ds, ZERO_SCALAR)) {
        throw new Error("Invalid derived secret: zero scalar");
      }
    }
    const emphemeralKey = base58decode(parsed.emphemeralKey);
    if (emphemeralKey.length !== 32) {
      throw new Error(
        "partial_derived_secrets element has invalid emphemeralKey length"
      );
    }

    const pubkey = base58decode(json.pubkey);
    if (!allSigners.some((s) => are_equal(s, pubkey))) {
      throw new Error(`partial_derived_secrets element is from unknown signer`);
    }

    return {
      origins,
      derivedSecrets,
      emphemeralKey,
      pubkey,
    };
  });
  if (msgParsed.length < 1) {
    throw new Error("partial_derived_secrets must have at least one element");
  }
  const emphemeralKey = msgParsed[0].emphemeralKey;

  if (msgParsed.length !== threshold) {
    throw new Error(
      `Obtained partial derived secrets (${msgParsed.length}) does not match wallet threshold (${threshold})`
    );
  }

  // check member duplicates
  msgParsed
    .map((m) => m.pubkey)
    .forEach((pk, idx, arr) => {
      if (arr.findIndex((p) => are_equal(p, pk)) !== idx) {
        throw new Error("Duplicate pubkey in messages!");
      }
    });

  for (let i = 1; i < msgParsed.length; i++) {
    if (!are_equal(emphemeralKey, msgParsed[i].emphemeralKey)) {
      throw new Error(
        "partial_derived_secrets elements have mismatched emphemeralKey"
      );
    }
  }

  /** @type {Key[]} */
  const piecesPub = [];
  /** @type {Key[]} */
  const piecesDerived = [];

  for (const mp of msgParsed) {
    for (let i = 0; i < mp.origins.length; i++) {
      const existingIdx = piecesPub.findIndex((p) =>
        are_equal(p, mp.origins[i])
      );
      if (existingIdx !== -1) {
        // already have this piece, check derived secret matches
        if (!are_equal(piecesDerived[existingIdx], mp.derivedSecrets[i])) {
          throw new Error(
            "Mismatched derived secret for the same origin pubkey"
          );
        }
      } else {
        piecesPub.push(mp.origins[i]);
        piecesDerived.push(mp.derivedSecrets[i]);
      }
    }
  }

  if (expectedPieces.length !== piecesPub.length) {
    throw new Error(
      `Obtained derived secrets pieces (${piecesPub.length}) does not match expected pieces count (${expectedPieces.length})`
    );
  }
  const expectedPiecesSorted = expectedPieces
    .slice()
    .sort((a, b) => key_compare(a, b));
  const piecesPubSorted = piecesPub.slice().sort((a, b) => key_compare(a, b));
  for (let i = 0; i < expectedPiecesSorted.length; i++) {
    if (!are_equal(expectedPiecesSorted[i], piecesPubSorted[i])) {
      throw new Error(
        `Obtained derived secrets pieces do not match expected pieces`
      );
    }
  }

  const piecesCount = combinations_count(
    allSigners.length - threshold + 1,
    allSigners.length
  );
  if (piecesPub.length !== piecesCount) {
    throw new Error(
      `Obtained derived secrets pieces (${piecesPub.length}) does not match expected pieces count (${piecesCount})`
    );
  }

  let derivedSecretPoint = ZERO_POINT;
  for (let i = 0; i < piecesPub.length; i++) {
    derivedSecretPoint = addKeys(derivedSecretPoint, piecesDerived[i]);
  }

  const x25519_derived_secret = ed25519pointToX25519point(
    new Uint8Array(derivedSecretPoint)
  );
  return x25519_derived_secret;
};
