import { array_to_hex, hex_to_array } from "../utils/bytes.mjs";
import {
  ge_frombytes,
  ge_tobytes,
  L,
  negate,
  point_power,
} from "../lib-ed25519/ed25519.mjs";
import {
  assertMultisigMessagen1,
  assertMultisigMessagenN,
} from "./MultisigMessage.mjs";
import {
  are_equal,
  binomial_coefficient,
  CHECK_AND_ASSERT_THROW_MES,
  CHECK_AND_ASSERT_MES,
  check_signature,
  combinations_count,
  encodeAddress,
  generate_signature,
  hash_to_scalar,
  key_compare,
  privKeyToPubKey,
  read_varint,
  sc_add,
  sc_check,
  sc_mul,
  write_varint,
} from "./utils.mjs";
import {
  addKeys,
  EIGHT_SCALAR,
  scalarmultKey,
  ZERO_POINT,
} from "../lib-ed25519/utils.mjs";
/** @typedef {import("../lib-ed25519/ed25519.types.js").Key} Key */
/** @typedef {import("./MultisigMessage.mjs").MultisigMessage} MultisigMessage */
/** @typedef {import("./MultisigMessage.mjs").MultisigMessage1} MultisigMessage1 */
/** @typedef {import("./MultisigMessage.mjs").MultisigMessageN} MultisigMessageN */

/** @typedef {{
 *     m_account_address: {
 *       m_spend_public_key: Key,
 *       m_view_public_key: Key,
 *     },
 *     m_spend_secret_key: Key,
 *     m_view_secret_key: Key,
 *     m_multisig_keys: Key[],
 * }} AccountKeys */

/**
 *
 * @param {number} num_signers
 * @param {number} threshold
 * @returns {number}
 */
export function multisig_kex_rounds_required(num_signers, threshold) {
  if (threshold > num_signers) {
    throw new Error("Threshold should be <= num_signers");
  }
  if (threshold < 1) {
    throw new Error("Threshold should be >= 1");
  }
  return num_signers - threshold + 1;
}

/**
 * @param {Key[]} participant_base_common_privkeys
 */
export function make_multisig_common_privkey(participant_base_common_privkeys) {
  if (participant_base_common_privkeys.length < 2) {
    throw new Error("Expected at least two privkeys");
  }
  const sorted = participant_base_common_privkeys
    .slice()
    .sort((a, b) => key_compare(a, b));
  const common_privkey_out = hash_to_scalar(sorted);
  return common_privkey_out;
}

export const MULTISIG_MAX_SIGNERS = 16;

/**
 *
 * @param {number} num_signers
 * @param {number} threshold
 */
export function multisig_setup_rounds_required(num_signers, threshold) {
  return multisig_kex_rounds_required(num_signers, threshold) + 1;
}
/**
 *
 * @param {number} round
 * @param {number} threshold
 * @param {number} num_signers
 */
export function check_multisig_config(round, threshold, num_signers) {
  CHECK_AND_ASSERT_THROW_MES(
    num_signers > 1,
    "Must be at least one other multisig signer."
  );
  CHECK_AND_ASSERT_THROW_MES(
    num_signers <= MULTISIG_MAX_SIGNERS,
    "Too many multisig signers specified (limit = 16 to prevent dangerous combinatorial explosion during key exchange)."
  );
  CHECK_AND_ASSERT_THROW_MES(
    num_signers >= threshold,
    "Multisig threshold may not be larger than number of signers."
  );
  CHECK_AND_ASSERT_THROW_MES(threshold > 0, "Multisig threshold must be > 0.");
  CHECK_AND_ASSERT_THROW_MES(round > 0, "Multisig kex round must be > 0.");
  CHECK_AND_ASSERT_THROW_MES(
    round <= multisig_setup_rounds_required(num_signers, threshold),
    "Trying to process multisig kex for an invalid round."
  );
}
/**
 *
 * @param {Key} base_privkey
 * @param {Key} base_pubkey
 * @param {number} current_round
 * @param {number} threshold
 * @param {Key[]} signers
 * @param {MultisigMessage[]} expanded_msgs
 * @param {Key[]} exclude_pubkeys
 * @param {boolean} incomplete_signer_set
 */
export function multisig_kex_process_round_msgs(
  base_privkey,
  base_pubkey,
  current_round,
  threshold,
  signers,
  expanded_msgs,
  exclude_pubkeys,
  incomplete_signer_set
) {
  check_multisig_config(current_round, threshold, signers.length);
  const kex_rounds_required = multisig_kex_rounds_required(
    signers.length,
    threshold
  );

  let evaluated_pubkeys = new KeyMapSet();

  if (threshold == 1 && current_round == kex_rounds_required) {
    // in the last main kex round of 1-of-N, all signers share a key so the local signer doesn't care about evaluating
    // recommendations from other signers
  } else if (current_round <= kex_rounds_required) {
    // for normal kex rounds, fully evaluate kex round messages
    evaluated_pubkeys = evaluate_multisig_kex_round_msgs(
      base_pubkey,
      current_round,
      signers,
      expanded_msgs,
      exclude_pubkeys,
      incomplete_signer_set
    );
  } //(current_round == kex_rounds_required + 1)
  else {
    // for the post-kex verification round, validate the last kex round's messages
    evaluated_pubkeys = evaluate_multisig_post_kex_round_msgs(
      base_pubkey,
      current_round,
      signers,
      expanded_msgs,
      incomplete_signer_set
    );
  }

  let keys_to_origins_map_out = new KeyMapSet();

  // prepare keys-to-origins map for updating the multisig account
  if (current_round < kex_rounds_required) {
    // normal kex round: make new keys
    keys_to_origins_map_out = multisig_kex_make_round_keys(
      base_privkey,
      evaluated_pubkeys
    );
  } else if (current_round >= kex_rounds_required) {
    // last kex round: collect the key shares recommended by other signers for the final aggregate key
    // post-kex verification round: save the keys found in input messages
    keys_to_origins_map_out = evaluated_pubkeys;
  }

  return keys_to_origins_map_out;
}

/**
 * INTERNAL
 *
 * brief: evaluate_multisig_kex_round_msgs - Evaluate pubkeys from a kex round in order to prepare for the next round.
 *    - Sanitizes input msgs.
 *    - Require uniqueness in: 'exclude_pubkeys'.
 *    - Requires each input pubkey be recommended by 'num_recommendations = expected_round' msg signers.
 *      - For a final multisig key to be truly 'M-of-N', each of the private key's components must be
 *        shared by (N - M + 1) signers.
 *    - Requires that msgs are signed by only keys in 'signers'.
 *    - Requires that each key in 'signers' recommends [num_signers - 2 CHOOSE (expected_round - 1)] pubkeys.
 *      - These should be derivations each signer recommends for round 'expected_round', excluding derivations shared
 *        with the local account.
 *    - Requires that 'exclude_pubkeys' has [num_signers - 1 CHOOSE (expected_round - 1)] pubkeys.
 *      - These should be derivations the local account has corresponding to round 'expected_round'.
 * param: base_pubkey - multisig account's base public key
 * param: expected_round - expected kex round of input messages
 * param: signers - expected participants in multisig kex
 * param: expanded_msgs - set of multisig kex messages to process
 * param: exclude_pubkeys - derivations held by the local account corresponding to round 'expected_round'
 * param: incomplete_signer_set - only require the minimum number of signers to complete this round
 *                                minimum = num_signers - (round num - 1)   (including local signer)
 * return: fully sanitized and validated pubkey:origins map for building the account's next kex round message
 *
 * @param {Key} base_pubkey
 * @param {number} expected_round
 * @param {Key[]} signers
 * @param {MultisigMessage[]} expanded_msgs
 * @param {Key[]} exclude_pubkeys
 * @param {boolean} incomplete_signer_set
 * @returns {KeyMapSet}
 */
export function evaluate_multisig_kex_round_msgs(
  base_pubkey,
  expected_round,
  signers,
  expanded_msgs,
  exclude_pubkeys,
  incomplete_signer_set
) {
  // exclude_pubkeys should all be unique
  exclude_pubkeys.forEach((pk, idx) => {
    if (exclude_pubkeys.findIndex((p) => are_equal(p, pk)) !== idx) {
      throw new Error("Duplicate pubkey in exclude_pubkeys");
    }
  });

  const { round, sanitized_pubkeys_out: pubkey_origins_map } =
    multisig_kex_msgs_sanitize_pubkeys(expanded_msgs, exclude_pubkeys);
  CHECK_AND_ASSERT_THROW_MES(
    round == expected_round,
    "Kex messages were for round [" +
      round +
      "], but expected round is [" +
      expected_round +
      "]"
  );

  pubkey_origins_map.remove_key_from_mapped_sets(base_pubkey);

  // evaluate pubkeys collected
  const origin_pubkeys_map = new KeyMapSet();

  // 1. each pubkey should be recommended by a precise number of signers
  const num_recommendations_per_pubkey_required = incomplete_signer_set
    ? 1
    : round;

  pubkey_origins_map.forEach((pubkey, origins) => {
    // expected amount = round_num
    // With each successive round, pubkeys are shared by incrementally larger groups,
    //  starting at 1 in round 1 (i.e. the local multisig key to start kex with).

    CHECK_AND_ASSERT_THROW_MES(
      origins.length >= num_recommendations_per_pubkey_required,
      "A pubkey recommended by multisig kex messages had an unexpected number of recommendations."
    );

    // map (sanitized) pubkeys back to origins
    for (const origin of origins) {
      origin_pubkeys_map.insert(origin, pubkey);
    }
  });

  // 2. the number of unique signers recommending pubkeys should equal the number of signers passed in (minus the local signer)
  // - if an incomplete set is allowed, then we need at least one signer to represent each subgroup in this round that
  //   doesn't include the local signer
  const num_signers_required = incomplete_signer_set
    ? signers.length - 1 - (round - 1)
    : signers.length - 1;
  CHECK_AND_ASSERT_THROW_MES(
    origin_pubkeys_map.size() >= num_signers_required,
    "Number of unique other signers recommending pubkeys does not equal number of required other signers " +
      "(kex round: " +
      round +
      ", num signers found: " +
      origin_pubkeys_map.size() +
      ", num signers required: " +
      num_signers_required +
      ")."
  );

  // 3. each origin should recommend a precise number of pubkeys
  const n_choose_k_f = binomial_coefficient;

  // other signers: (N - 2) choose (msg_round_num - 1)
  // - Each signer recommends keys they share with other signers.
  // - In each round, every group of size 'round num' will have a key. From a single signer's perspective,
  //   they will share a key with every group of size 'round num - 1' of other signers.
  // - Since 'origins pubkey map' excludes keys shared with the local account, only keys shared with participants
  //   'other than local and self' will be in the map (e.g. N - 2 signers).
  // - Other signers will recommend (N - 2) choose (msg_round_num - 1) pubkeys (after removing keys shared with local).
  // Note: Keys shared with local are filtered out to facilitate kex round boosting, where one or more signers may
  //       have boosted the local signer (implying they didn't have access to the local signer's previous round msg).
  const expected_recommendations_others = n_choose_k_f(
    signers.length - 2,
    round - 1
  );

  // local: (N - 1) choose (msg_round_num - 1)
  const expected_recommendations_self = n_choose_k_f(
    signers.length - 1,
    round - 1
  );

  // note: expected_recommendations_others would be 0 in the last round of 1-of-N, but we don't call this function for
  //       that case
  CHECK_AND_ASSERT_THROW_MES(
    expected_recommendations_self > 0 && expected_recommendations_others > 0,
    "Bad num signers or round num (possibly numerical limits exceeded)."
  );

  // check that local account recommends expected number of keys
  CHECK_AND_ASSERT_THROW_MES(
    exclude_pubkeys.length == expected_recommendations_self,
    "Local account did not recommend expected number of multisig keys."
  );

  origin_pubkeys_map.forEach((origin, pubkeys) => {
    CHECK_AND_ASSERT_THROW_MES(
      pubkeys.length == expected_recommendations_others,
      "A multisig signer recommended an unexpected number of pubkeys."
    );

    // 2 (continued). only expected signers should be recommending keys
    CHECK_AND_ASSERT_THROW_MES(
      signers.find((s) => are_equal(s, origin)) !== undefined,

      "Multisig kex message with unexpected signer encountered."
    );
  });

  return pubkey_origins_map;
}

/**
 * INTERNAL
 *
 * brief: evaluate_multisig_post_kex_round_msgs - Evaluate messages for the post-kex verification round.
 *    - Sanitizes input msgs.
 *    - Requires that only one pubkey is recommended.
 *    - Requires that all signers (other than self) recommend that one pubkey.
 * param: base_pubkey - multisig account's base public key
 * param: expected_round - expected kex round of input messages
 * param: signers - expected participants in multisig kex
 * param: expanded_msgs - set of multisig kex messages to process
 * param: incomplete_signer_set - only require the minimum amount of messages to complete this round (1 message)
 * return: sanitized and validated pubkey:origins map
 *
 * @param {Key} base_pubkey
 * @param {number} expected_round
 * @param {Key[]} signers
 * @param {MultisigMessage[]} expanded_msgs
 * @param {boolean} incomplete_signer_set
 * @returns {KeyMapSet}
 */
export function evaluate_multisig_post_kex_round_msgs(
  base_pubkey,
  expected_round,
  signers,
  expanded_msgs,
  incomplete_signer_set
) {
  // sanitize input messages

  const dummy = [new Uint8Array(32).fill(0)]; // dummy exclude_pubkeys
  const { round, sanitized_pubkeys_out: pubkey_origins_map } =
    multisig_kex_msgs_sanitize_pubkeys(expanded_msgs, dummy);

  CHECK_AND_ASSERT_THROW_MES(
    round == expected_round,
    "Kex messages were for round [" +
      round +
      "], but expected round is [" +
      expected_round +
      "]"
  );

  // note: do NOT remove the local signer from the pubkey origins map, since the post-kex round can be force-updated with
  //       just the local signer's post-kex message (if the local signer were removed, then the post-kex message's pubkeys
  //       would be completely deleted)

  // evaluate pubkeys collected

  // 1) there should only be two pubkeys
  CHECK_AND_ASSERT_THROW_MES(
    pubkey_origins_map.size() == 2,
    "Multisig post-kex round messages from other signers did not all contain two pubkeys."
  );

  // 2) both keys should be recommended by the same set of signers
  {
    const keys = [...pubkey_origins_map.keys()];
    const first = pubkey_origins_map
      .get(keys[0])
      .slice()
      .sort((a, b) => key_compare(a, b));
    const second = pubkey_origins_map
      .get(keys[1])
      .slice()
      .sort((a, b) => key_compare(a, b));
    if (first.length !== second.length) {
      throw new Error(
        "Multisig post-kex round messages not all arrays same size"
      );
    }
    for (let i = 0; i < first.length; i++) {
      if (!are_equal(first[i], second[i])) {
        throw new Error(
          "Multisig post-kex round messages from other signers did not all recommend the same pubkey pair."
        );
      }
    }
  }

  // 3) all signers should be present in the recommendation list (unless an incomplete list is permitted)
  const origins = [...pubkey_origins_map.get(pubkey_origins_map.keys()[0])];
  if (origins.find((x) => are_equal(x, base_pubkey)) === undefined) {
    origins.push(base_pubkey); //add self if missing
  }

  const num_signers_required = incomplete_signer_set ? 1 : signers.length;

  CHECK_AND_ASSERT_THROW_MES(
    origins.length >= num_signers_required,
    "Multisig post-kex round message origins don't line up with multisig signer set " +
      "(num signers found: " +
      origins.length +
      ", num signers required: " +
      num_signers_required +
      ")."
  );

  for (const origin of origins) {
    // note: if num_signers_required == signers.size(), then this test will ensure all signers are present in 'origins',
    //       which contains only unique pubkeys
    CHECK_AND_ASSERT_THROW_MES(
      signers.find((s) => are_equal(s, origin)) !== undefined,
      "An unknown origin recommended a multisig post-kex verification message."
    );
  }

  return pubkey_origins_map;
}

/**
 * INTERNAL
 *
 * brief: multisig_kex_make_round_keys - Makes a kex round's keys.
 *    - Involves DH exchanges with pubkeys provided by other participants.
 *    - Conserves mapping [pubkey -> DH derivation] : [origin keys of participants that share this secret with you].
 * param: base_privkey - account's base private key, for performing DH exchanges and signing messages
 * param: pubkey_origins_map - map between pubkeys to produce DH derivations with and identity keys of
 *    participants who will share each derivation with you
 * outparam: derivation_origins_map_out - map between DH derivations (shared secrets) and identity keys
 *
 * @param {Key} base_privkey
 * @param {KeyMapSet} pubkey_origins_map
 * @returns {KeyMapSet}
 */
export function multisig_kex_make_round_keys(base_privkey, pubkey_origins_map) {
  const derivation_origins_map_out = new KeyMapSet();

  pubkey_origins_map.forEach((pubkey, origins) => {
    // pubkey_and_origins.first = pubkey , pubkey_and_origins.second = origins
    //
    // D = 8 * k_base * K_pubkey
    // note: must be mul8 (cofactor), otherwise it is possible to leak to a malicious participant if the local
    //       base_privkey is a multiple of 8 or not
    //

    let derivation_rct = scalarmultKey(pubkey, base_privkey);
    derivation_rct = scalarmultKey(derivation_rct, EIGHT_SCALAR);
    derivation_origins_map_out.set(derivation_rct, origins);
  });

  return derivation_origins_map_out;
}

/**
 * @typedef {Record<string, string[]>} KeyMapSetState
 */

export class KeyMapSet {
  /** @type {Map<string, Set<string>>} */
  #data = new Map();

  /**
   *
   * @param {KeyMapSetState} [initialData]
   */
  constructor(initialData) {
    if (initialData) {
      for (const [k, v] of Object.entries(initialData)) {
        this.#data.set(k, new Set(v));
      }
    }
  }

  /**
   * @returns {KeyMapSetState}
   */
  export() {
    /** @type {KeyMapSetState} */
    const obj = {};
    this.#data.forEach((set, key) => {
      obj[key] = Array.from(set);
    });
    return obj;
  }

  /**
   * @param {Key} key
   * @param {Key} value
   */
  insert(key, value) {
    const key_s = array_to_hex(key);
    const value_s = array_to_hex(value);
    if (!this.#data.has(key_s)) {
      this.#data.set(key_s, new Set());
    }
    const s = this.#data.get(key_s);
    if (!s) {
      throw new Error("Unexpected");
    }
    s.add(value_s);
  }

  /**
   *
   * @param {Key} key
   * @param {Key[]} values
   */
  set(key, values) {
    const key_s = array_to_hex(key);
    this.#data.set(key_s, new Set(values.map((v) => array_to_hex(v))));
  }

  /**
   * INTERNAL
   *
   * brief: remove_key_from_mapped_sets - Remove a specified key from the mapped sets in a multisig keyset map.
   * param: key_to_remove - specified key to remove
   * @param {Key} key_to_remove
   */
  remove_key_from_mapped_sets(key_to_remove) {
    const key_s = array_to_hex(key_to_remove);
    for (const [k, s] of this.#data) {
      if (s.has(key_s)) {
        s.delete(key_s);
      }
      if (s.size === 0) {
        this.#data.delete(k);
      }
    }
  }

  /**
   *
   * @param {(k: Key, keys: Key[]) => void} callback
   */
  forEach(callback) {
    for (const [k, s] of this.#data) {
      const key = hex_to_array(k);
      const keys = Array.from(s).map((v) => hex_to_array(v));
      callback(key, keys);
    }
  }

  size() {
    return this.#data.size;
  }

  /**
   * @param {Key} key
   */
  count(key) {
    const key_s = array_to_hex(key);
    return this.#data.has(key_s) ? 1 : 0;
  }

  clear() {
    this.#data.clear();
  }

  /**
   * @param {KeyMapSet} source
   */
  copy(source) {
    source.forEach((k, v) => {
      this.set(k, v);
    });
  }

  keys() {
    return Array.from(this.#data.keys()).map((k) => hex_to_array(k));
  }

  /**
   * @param {Key} key
   */
  get(key) {
    const key_s = array_to_hex(key);
    const s = this.#data.get(key_s);
    if (!s) {
      throw new Error("No such key");
    }
    return Array.from(s).map((v) => hex_to_array(v));
  }

  dump() {
    let s = "";
    for (const [k, val] of this.#data) {
      s += `- ${k}:\n`;
      for (const element of val) {
        s += `    - ${element}\n`;
      }
    }
    return s;
  }
}

/**
 *
 * @param {MultisigMessage[]} expanded_msgs
 * @param {Key[]} exclude_pubkeys
 */
export function multisig_kex_msgs_sanitize_pubkeys(
  expanded_msgs,
  exclude_pubkeys
) {
  const sanitized_pubkeys_out = new KeyMapSet();

  CHECK_AND_ASSERT_THROW_MES(
    expanded_msgs.length > 0,
    "At least one input message expected."
  );

  const round = expanded_msgs[0].round;
  check_messages_round(expanded_msgs, round);

  // get all pubkeys from input messages, add them to pubkey:origins map
  // - origins = all the signing pubkeys that recommended a given msg pubkey
  for (const expanded_msg of expanded_msgs) {
    // in round 1, only the signing pubkey is treated as a msg pubkey
    if (round == 1) {
      assertMultisigMessagen1(expanded_msg);

      // note: ignores duplicates
      sanitized_pubkeys_out.insert(
        expanded_msg.m_signing_pubkey,
        expanded_msg.m_signing_pubkey
      );
    }
    // in other rounds, only the msg pubkeys are treated as msg pubkeys
    else {
      assertMultisigMessagenN(expanded_msg);

      // copy all pubkeys from message into list
      for (const pubkey of expanded_msg.m_msg_pubkeys) {
        if (exclude_pubkeys.find((p) => are_equal(p, pubkey))) {
          continue;
        }

        // note: ignores duplicates
        sanitized_pubkeys_out.insert(pubkey, expanded_msg.m_signing_pubkey);
      }
    }
  }

  return { round, sanitized_pubkeys_out };
}

/**
 *
 * @param {MultisigMessage[]} expanded_msgs
 * @param {number} expected_round
 */
export function check_messages_round(expanded_msgs, expected_round) {
  CHECK_AND_ASSERT_THROW_MES(
    expanded_msgs.length > 0,
    "At least one input message expected."
  );
  for (const expanded_msg of expanded_msgs) {
    CHECK_AND_ASSERT_THROW_MES(
      expanded_msg.round == expected_round,
      "All messages must have the same kex round number."
    );
  }
}

/**
 * INTERNAL
 *
 * brief: calculate_multisig_keypair_from_derivation - wrapper on calculate_multisig_keypair() for an input public key
 *    Converts an input public key into a crypto private key (type cast, does not change serialization),
 *    then passes it to get_multisig_blinded_secret_key().
 *
 *    Result:
 *      - privkey = H(derivation)
 *      - pubkey = privkey * G
 * param: derivation - a curve point
 * outparam: derived_pubkey_out - public key of the resulting privkey
 * return: multisig private key
 *
 * @param {Key} derivation
 */
//----------------------------------------------------------------------------------------------------------------------
export function calculate_multisig_keypair_from_derivation(derivation) {
  const blinded_skey = get_multisig_blinded_secret_key(derivation);
  const derived_pubkey_out = privKeyToPubKey(blinded_skey);
  return { blinded_skey, derived_pubkey_out };
}

/**
 *
 * @param {Key} key
 * @returns
 */
export function is_null_skey(key) {
  return are_equal(key, new Uint8Array(32).fill(0));
}

const HASH_KEY_MULTISIG = new Uint8Array([
  0x4d, 0x75, 0x6c, 0x74, 0x69, 0x73, 0x69, 0x67, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
]);

/**
 * @param {Key} key
 * @return {Key}
 * */
export function get_multisig_blinded_secret_key(key) {
  CHECK_AND_ASSERT_THROW_MES(
    !is_null_skey(key),
    "Unexpected null secret key (danger!)."
  );

  const multisig_salt = HASH_KEY_MULTISIG;
  CHECK_AND_ASSERT_THROW_MES(
    HASH_KEY_MULTISIG.length === 32,
    "Hash domain separator is an unexpected size"
  );

  // private key = H(key, domain-sep)
  const result = hash_to_scalar([key, multisig_salt]);
  return result;
}

/**
 * INTERNAL
 *
 * brief: generate_multisig_aggregate_key - generates a multisig public spend key via key aggregation
 *    Key aggregation via aggregation coefficients prevents key cancellation attacks.
 *    See: https://www.getmonero.org/resources/research-lab/pubs/MRL-0009.pdf
 * param: final_keys - address components (public keys) obtained from other participants (not shared with local)
 * param: privkeys_inout - private keys of address components known by local; each key will be multiplied by an aggregation
 *                         coefficient (return by reference)
 * return: final multisig public spend key for the account
 *
 *
 * @param {Key[]} final_keys
 * @param {Key[]} privkeys_inout
 * @param {Map<string, string>} pubkey_to_coeffpubkey_hex_out
 * @returns {Key}
 */
//----------------------------------------------------------------------------------------------------------------------
export function generate_multisig_aggregate_key(
  final_keys,
  privkeys_inout,
  pubkey_to_coeffpubkey_hex_out
) {
  // Note: this is a copy of the input array, so the original is not modified
  // The same as in C++ code
  // collect all public keys that will go into the spend key (these don't need to be memsafe)
  final_keys = final_keys.slice();

  // 1. convert local multisig private keys to pub keys
  // 2. insert to final keyset if not there yet
  // 3. save the corresponding index of input priv key set for later reference

  /** @type {Map<string, number>} */
  const own_keys_mapping_hex = new Map();

  for (
    let multisig_keys_index = 0;
    multisig_keys_index < privkeys_inout.length;
    multisig_keys_index++
  ) {
    const pubkey = privKeyToPubKey(privkeys_inout[multisig_keys_index]);
    const pubkey_hex = array_to_hex(pubkey);
    own_keys_mapping_hex.set(pubkey_hex, multisig_keys_index);
    final_keys.push(pubkey);
  }

  // sort input final keys for computing aggregation coefficients (lowest to highest)
  // note: input should be sanitized (no duplicates)
  final_keys.sort((a, b) => key_compare(a, b));
  final_keys.forEach((pk, idx) => {
    if (final_keys.findIndex((p) => are_equal(p, pk)) !== idx) {
      throw new Error("Duplicate pubkey in final_keys");
    }
  });

  let aggregate_key = ZERO_POINT;
  for (const key of final_keys) {
    // get aggregation coefficient
    const coeff = compute_multisig_aggregation_coefficient(final_keys, key);

    // convert private key if possible
    // note: retain original priv key index in input list, in case order matters upstream
    const found_key_second = own_keys_mapping_hex.get(array_to_hex(key));
    if (found_key_second !== undefined) {
      // k_agg = coeff*k_base
      privkeys_inout[found_key_second] = sc_mul(
        privkeys_inout[found_key_second],
        coeff
      );

      CHECK_AND_ASSERT_THROW_MES(
        !is_null_skey(privkeys_inout[found_key_second]),
        "Multisig privkey with aggregation coefficient unexpectedly null."
      );
    }

    // convert public key (pre-merge operation)
    // K_agg = coeff*K_base
    const converted_pubkey = scalarmultKey(key, coeff);

    pubkey_to_coeffpubkey_hex_out.set(
      array_to_hex(key),
      array_to_hex(converted_pubkey)
    );

    // build aggregate key (merge operation)
    aggregate_key = addKeys(aggregate_key, converted_pubkey);
  }
  return aggregate_key;
}

/**
 * INTERNAL
 *
 * brief: compute_multisig_aggregation_coefficient - creates aggregation coefficient for a specific public key in a set
 *    of public keys
 *
 *    WARNING: The coefficient will only be deterministic if...
 *      1) input keys are pre-sorted
 *         - tested here
 *      2) input keys are in canonical form (compressed points in the prime-order subgroup of Ed25519)
 *         - untested here for performance
 * param: sorted_keys - set of component public keys that will be merged into a multisig public spend key
 * param: aggregation_key - one of the component public keys
 * return: aggregation coefficient
 *
 *  @param {Key[]} sorted_keys
 * @param {Key} aggregation_key
 */
//----------------------------------------------------------------------------------------------------------------------
export function compute_multisig_aggregation_coefficient(
  sorted_keys,
  aggregation_key
) {
  // Check that input keys are sorted
  for (let i = 1; i < sorted_keys.length; i++) {
    CHECK_AND_ASSERT_THROW_MES(
      key_compare(sorted_keys[i - 1], sorted_keys[i]) < 0,
      "Input keys to compute_multisig_aggregation_coefficient() must be pre-sorted."
    );
  }

  // aggregation key must be in sorted_keys
  CHECK_AND_ASSERT_THROW_MES(
    sorted_keys.findIndex((k) => are_equal(k, aggregation_key)) !== -1,
    "Aggregation key expected to be in input keyset."
  );

  const salt = new Uint8Array(32).fill(0);
  // Fill "Multisig_key_agg" into salt
  salt.set([
    0x4d, 0x75, 0x6c, 0x74, 0x69, 0x73, 0x69, 0x67, 0x5f, 0x6b, 0x65, 0x79,
    0x5f, 0x61, 0x67, 0x67,
  ]);

  // coeff = H(aggregation_key, sorted_keys, domain-sep)
  const coeff = hash_to_scalar([aggregation_key, ...sorted_keys, salt]);

  // note: coefficient is considered public knowledge, no need to memwipe data
  return coeff;
}
