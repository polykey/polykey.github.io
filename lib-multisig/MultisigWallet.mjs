import { addKeys, ZERO_POINT, ZERO_SCALAR } from "../lib-ed25519/utils.mjs";
import { keccak256_arrays } from "../lib-hashes/keccak.hash_arrays.mjs";
import { array_to_hex, hex_to_array } from "../utils/bytes.mjs";
import {
  multisig_kex_msg,
  packMultisigMessage,
  unpackMultisigMessageRound1,
  unpackMultisigMessageRoundN,
} from "./MultisigMessage.mjs";
import {
  calculate_multisig_keypair_from_derivation,
  check_messages_round,
  generate_multisig_aggregate_key,
  get_multisig_blinded_secret_key,
  KeyMapSet,
  make_multisig_common_privkey,
  multisig_kex_process_round_msgs,
  multisig_kex_rounds_required,
  MULTISIG_MAX_SIGNERS,
  multisig_setup_rounds_required,
} from "./MultisigWallet.funcs.mjs";
import {
  combine_partial_signatures,
  get_nonces_msg_for_message,
  get_partial_signature,
} from "./MultisigWallet.signing.mjs";
import {
  x25519_get_derived_partial_secrets,
  x25519_join_derived_secrets,
} from "./MultisigWallet.x25519.mjs";
import {
  are_equal,
  CHECK_AND_ASSERT_THROW_MES,
  encodeAddress,
  isInMainSubgroup,
  key_compare,
  privKeyToPubKey,
} from "./utils.mjs";

/** @typedef {import("../lib-ed25519/ed25519.types.js").Key} Key */
/** @typedef {import("./MultisigMessage.mjs").MultisigMessage} MultisigMessage */
/** @typedef {import("./MultisigMessage.mjs").MultisigMessage1} MultisigMessage1 */
/** @typedef {import("./MultisigMessage.mjs").MultisigMessageN} MultisigMessageN */
/** @typedef {import("./MultisigWallet.funcs.mjs").AccountKeys} AccountKeys */
/** @typedef {import("./MultisigWallet.funcs.mjs").KeyMapSetState} KeyMapSetState */

/**
 * @typedef {Object} WalletParamsNew
 * @property {Key} privSpendKey
 * @property {Key} privViewKey
 * @property {string} name
 * @property {boolean} [areKeysFromRegularWallet] If true, then privSpendKey and privViewKey are from regular wallet, not multisig
 * @property {Key} r_secret_base
 */

/**
 * @typedef {Object} WalletState
 * @property {string} privSpendKey
 * @property {string} privViewKey
 * @property {string|null} _wallet_m_spend_secret_key
 * @property {string|null} _wallet_m_view_secret_key
 * @property {string} name
 * @property {string} _m_next_round_kex_message
 * @property {string[]} _m_signers
 * @property {string|null} _m_common_privkey
 * @property {string|null} _m_common_pubkey
 * @property {string[]} _m_multisig_privkeys
 * @property {KeyMapSetState} _m_kex_keys_to_origins_map
 * @property {number} _m_kex_rounds_complete
 * @property {number} _m_threshold
 * @property {KeyMapSetState} aggregate_part_origins
 * @property {string | null} m_multisig_pubkey
 * @property {string | null} signing_r_secret_base
 * @property {string[] | null} _m_signers_viewkeys
 *
 */

export class MultisigWallet {
  /**
   * @param {WalletParamsNew | WalletState} opts
   */
  constructor(opts) {
    if ("_m_signers" in opts) {
      // Loading from state
      this.privSpendKey = hex_to_array(opts.privSpendKey);
      this.privViewKey = hex_to_array(opts.privViewKey);
      this.name = opts.name;
      this._wallet_m_spend_secret_key = opts._wallet_m_spend_secret_key
        ? hex_to_array(opts._wallet_m_spend_secret_key)
        : undefined;
      this._wallet_m_view_secret_key = opts._wallet_m_view_secret_key
        ? hex_to_array(opts._wallet_m_view_secret_key)
        : undefined;
      this._m_next_round_kex_message = opts._m_next_round_kex_message;
      this._m_signers = opts._m_signers.map((k) => hex_to_array(k));
      this._m_common_privkey = opts._m_common_privkey
        ? hex_to_array(opts._m_common_privkey)
        : null;
      this._m_common_pubkey = opts._m_common_pubkey
        ? hex_to_array(opts._m_common_pubkey)
        : null;
      this._m_multisig_privkeys = opts._m_multisig_privkeys.map((k) =>
        hex_to_array(k)
      );
      this._m_kex_keys_to_origins_map = new KeyMapSet(
        opts._m_kex_keys_to_origins_map
      );
      this._m_kex_rounds_complete = opts._m_kex_rounds_complete;
      this._m_threshold = opts._m_threshold;
      this.aggregate_part_origins = new KeyMapSet(opts.aggregate_part_origins);
      this.m_multisig_pubkey = opts.m_multisig_pubkey
        ? hex_to_array(opts.m_multisig_pubkey)
        : undefined;

      this.pubSpendKey = privKeyToPubKey(this.privSpendKey);
      this.pubViewKey = privKeyToPubKey(this.privViewKey);

      const isWalletOldOneRemoveMe = [
        `ef81d7082f56c22352270e3f046d4e299f53e018ce946197ffbb56e976673b26`,
        `aadf43088bea1eb338ef417f5e160807ab28268a3ba6a302109c350c017515fd`,
        `def91a9f020ba51d4e88bbbca1017e8a920d167ab13ff66539b89bc5ab760e65`,
      ].includes(array_to_hex(this.pubSpendKey));

      if (opts.signing_r_secret_base) {
        this.signing.r_secret_base = hex_to_array(opts.signing_r_secret_base);
      } else {
        if (!isWalletOldOneRemoveMe) {
          throw new Error("signing.r_secret_base is required in wallet state");
        }

        this.signing.r_secret_base = keccak256_arrays([
          new Uint8Array([1, 2, 3, 4, 5, 11, 2, 1, 12]),
          this.privSpendKey,
        ]);
      }

      this._m_signers_viewkeys = opts._m_signers_viewkeys
        ? opts._m_signers_viewkeys.map((k) => hex_to_array(k))
        : null;

      return;
    }

    if (opts.areKeysFromRegularWallet) {
      /** Original, non-multisig key. Prefixed with wallet to avoid confusion with account */
      this._wallet_m_spend_secret_key = opts.privSpendKey;
      /** Original, non-multisig key. Prefixed with wallet to avoid confusion with account */
      this._wallet_m_view_secret_key = opts.privViewKey;

      console.info(
        "Opened with regular wallet keys, adress = " +
          encodeAddress(
            privKeyToPubKey(opts.privSpendKey),
            privKeyToPubKey(opts.privViewKey)
          )
      );

      this.privSpendKey = get_multisig_blinded_secret_key(opts.privSpendKey);
      this.privViewKey = get_multisig_blinded_secret_key(opts.privViewKey);
    } else {
      this.privSpendKey = opts.privSpendKey;
      this.privViewKey = opts.privViewKey;
    }
    this.pubSpendKey = privKeyToPubKey(this.privSpendKey);
    this.pubViewKey = privKeyToPubKey(this.privViewKey);
    this.name = opts.name;

    if (!opts.r_secret_base) {
      throw new Error("r_secret_base is required for multisig wallet creation");
      // this.signing.r_secret_base = new Uint8Array(32).fill(0);
      // crypto.getRandomValues(this.signing.r_secret_base);
    } else {
      this.signing.r_secret_base = opts.r_secret_base;
    }
    /*
    console.info(`========================== Wallet ${name} created ==========================`);
    console.info("privSpendKey", array_to_hex(this.privSpendKey), this.privSpendKey);
    console.info("pubSpendKey", array_to_hex(this.pubSpendKey), this.pubSpendKey);
    console.info("privViewKey", array_to_hex(this.privViewKey), this.privViewKey);
    console.info("pubViewKey", array_to_hex(this.pubViewKey), this.pubViewKey);
    */
  }

  /**
   * @returns {WalletState}
   */
  export() {
    return {
      privSpendKey: array_to_hex(this.privSpendKey),
      privViewKey: array_to_hex(this.privViewKey),
      _wallet_m_spend_secret_key: this._wallet_m_spend_secret_key
        ? array_to_hex(this._wallet_m_spend_secret_key)
        : null,
      _wallet_m_view_secret_key: this._wallet_m_view_secret_key
        ? array_to_hex(this._wallet_m_view_secret_key)
        : null,
      name: this.name,
      _m_next_round_kex_message: this._m_next_round_kex_message,
      _m_signers: this._m_signers.map((k) => array_to_hex(k)),
      _m_common_privkey: this._m_common_privkey
        ? array_to_hex(this._m_common_privkey)
        : "",
      _m_common_pubkey: this._m_common_pubkey
        ? array_to_hex(this._m_common_pubkey)
        : "",
      _m_multisig_privkeys: this._m_multisig_privkeys.map((k) =>
        array_to_hex(k)
      ),
      _m_kex_keys_to_origins_map: this._m_kex_keys_to_origins_map.export(),
      _m_kex_rounds_complete: this._m_kex_rounds_complete,
      _m_threshold: this._m_threshold,
      aggregate_part_origins: this.aggregate_part_origins.export(),
      m_multisig_pubkey: this.m_multisig_pubkey
        ? array_to_hex(this.m_multisig_pubkey)
        : null,
      signing_r_secret_base: this.signing.r_secret_base
        ? array_to_hex(this.signing.r_secret_base)
        : null,
      _m_signers_viewkeys: this._m_signers_viewkeys
        ? this._m_signers_viewkeys.map((k) => array_to_hex(k))
        : null,
    };
  }

  get _m_base_privkey() {
    return this.privSpendKey;
  }
  get _m_base_pubkey() {
    return this.pubSpendKey;
  }
  get _m_base_common_privkey() {
    return this.privViewKey;
  }
  get _m_view_secret_key() {
    return this._m_base_privkey;
  }

  _m_kex_rounds_complete = 0;
  _m_threshold = 0;

  prepare_multisig() {
    const msg = packMultisigMessage(
      {
        isRound1: true,
        round: 1,
        m_signing_pubkey: this.pubSpendKey,
        privViewKey: this.privViewKey,
      },
      this.privSpendKey
    );
    return msg;
  }

  /**
   *
   * @param {number} threshold
   * @param {string[]} msgs_raw
   */
  make_multisig(threshold, msgs_raw) {
    const msgs = msgs_raw.map((msg) => unpackMultisigMessageRound1(msg));

    if (
      !msgs.find(
        (m) =>
          are_equal(m.m_signing_pubkey, this.pubSpendKey) &&
          are_equal(m.privViewKey, this.privViewKey)
      )
    ) {
      // Just add myself
      msgs.push({
        m_signing_pubkey: this.pubSpendKey,
        privViewKey: this.privViewKey,
        isRound1: true,
        round: 1,
      });
    }

    const signers = msgs.map((m) => m.m_signing_pubkey);
    this._initialize_kex(threshold, signers, msgs);

    CHECK_AND_ASSERT_THROW_MES(
      this.account_is_active(),
      "Failed to activate multisig account."
    );

    {
      this._m_signers_viewkeys = [];
      for (const signer of this._m_signers) {
        const msg = msgs.find((m) => are_equal(m.m_signing_pubkey, signer));
        if (!msg) {
          throw new Error("Internal error: signer message not found");
        }
        this._m_signers_viewkeys.push(msg.privViewKey);
      }
    }

    return this._m_next_round_kex_message;
  }

  get_next_kex_round_msg() {
    return this._m_next_round_kex_message;
  }
  /**
   * @param {MultisigMessage[]} expanded_msgs
   * @param {boolean} incomplete_signer_set
   */

  /** @type {Key[]} */
  _m_multisig_privkeys = [];
  _m_kex_keys_to_origins_map = new KeyMapSet();

  /** Wallet instance */
  get _m_original_view_secret_key() {
    return this._wallet_m_view_secret_key;
  }
  /** Wallet instance */
  get m_original_address() {
    if (!this._wallet_m_spend_secret_key || !this._wallet_m_view_secret_key) {
      throw new Error(
        "_wallet_m_spend_secret_key or _wallet_m_view_secret_key is not set"
      );
    }
    return encodeAddress(
      privKeyToPubKey(this._wallet_m_spend_secret_key),
      privKeyToPubKey(this._wallet_m_view_secret_key)
    );
  }
  /** Wallet instance */
  get m_multisig_threshold() {
    return this._m_threshold;
  }
  /** Wallet instance */
  get m_multisig_signers() {
    return this._m_signers;
  }

  /** Wallet instance. Same as m_multisig_pubkey*/
  get _m_spend_public_key() {
    return this.m_multisig_pubkey;
  }

  get _view_secret_key() {
    return this._m_common_privkey;
  }

  /** Wallet instance */
  get m_multisig_rounds_passed() {
    return this._m_kex_rounds_complete;
  }

  /**
   * For aggregation of multisig parts origin tracking
   */
  aggregate_part_origins = new KeyMapSet();

  validate_aggregate_part_origins() {
    // By elements count we can determine is it our subset or not
    // And TODO: Check that all privkeys mapped to public keys in this new map with proper count of elements
    // Count is X = set count = not our subset
    // Count is X-1 = our subset
    //
    // this.m_multisig_pubkey
    // this._m_multisig_privkeys
    //

    if (!this.m_multisig_pubkey) {
      throw new Error("m_multisig_pubkey is not set");
    }

    const subSetLength =
      this.m_multisig_signers.length - this.m_multisig_threshold + 1;

    {
      // First, validate that all keys in the map summs into correct multisig pubkey
      const pubkeys = [...this.aggregate_part_origins.keys()];
      let aggregate_key = ZERO_POINT;
      for (const pk of pubkeys) {
        aggregate_key = addKeys(aggregate_key, pk);
      }
      if (!are_equal(aggregate_key, this.m_multisig_pubkey)) {
        throw new Error(
          "Internal error: aggregate_key does not match m_multisig_pubkey"
        );
      }
    }

    /** @type {Key[]} */
    const shouldBeKnownPubkeys = [];
    this.aggregate_part_origins.forEach((publicKey, origins) => {
      if (origins.length === subSetLength) {
        // Not our subset
      } else if (origins.length === subSetLength - 1) {
        // Our subset
        shouldBeKnownPubkeys.push(publicKey);
      } else {
        throw new Error(
          "Internal error: Unexpected origins length in aggregate_part_origins"
        );
      }
    });

    if (shouldBeKnownPubkeys.length !== this._m_multisig_privkeys.length) {
      throw new Error("Internal error: Unexpected shouldBeKnownPubkeys length");
    }
    shouldBeKnownPubkeys.sort((a, b) => key_compare(a, b));
    const reallyKnownPubkeys = this._m_multisig_privkeys
      .map((sk) => privKeyToPubKey(sk))
      .slice()
      .sort((a, b) => key_compare(a, b));
    for (let i = 0; i < shouldBeKnownPubkeys.length; i++) {
      if (!are_equal(shouldBeKnownPubkeys[i], reallyKnownPubkeys[i])) {
        throw new Error(
          "Internal error: Unexpected shouldBeKnownPubkeys value"
        );
      }
    }
  }

  /** @type {Key | undefined} */
  m_multisig_pubkey;

  /**
   * @param {number} kex_rounds_required
   * @param {KeyMapSet} result_keys_to_origins_map
   */
  _finalize_kex_update(kex_rounds_required, result_keys_to_origins_map) {
    /** @type {Key[]} */
    const next_msg_keys = [];

    if (this._m_kex_rounds_complete == kex_rounds_required) {
      if (!this.m_multisig_pubkey) {
        throw new Error("m_multisig_pubkey is not set");
      }
      // post-kex verification round: check that the multisig pubkey and common pubkey were recommended by other signers
      CHECK_AND_ASSERT_THROW_MES(
        result_keys_to_origins_map.count(this.m_multisig_pubkey) > 0,
        "Multisig post-kex round: expected multisig pubkey wasn't found in input messages."
      );
      if (!this._m_common_pubkey) {
        throw new Error("m_common_pubkey is not set");
      }
      CHECK_AND_ASSERT_THROW_MES(
        result_keys_to_origins_map.count(this._m_common_pubkey) > 0,
        "Multisig post-kex round: expected common pubkey wasn't found in input messages."
      );

      // save keys that should be recommended to other signers
      // - for convenience, re-recommend the post-kex verification message once an account is complete

      next_msg_keys.push(this.m_multisig_pubkey);
      next_msg_keys.push(this._m_common_pubkey);
    } else if (this._m_kex_rounds_complete + 1 == kex_rounds_required) {
      // finished with main kex rounds (have set of msgs to complete address)

      // when 'completing the final round', result keys are other signers' shares of the final key

      const result_keys = [...result_keys_to_origins_map.keys()];

      /**
       * Map original pubkey (hex) to coeff*pubkey (hex)
       * @type {Map<string, string>}
       * */
      const coeff_keys = new Map();
      this.m_multisig_pubkey = generate_multisig_aggregate_key(
        result_keys,
        this._m_multisig_privkeys,
        coeff_keys
      );

      /*
      console.info(
        `Wallet ${this.name} coeff_keys: \n` +
          [...coeff_keys.entries()].map(([k, v]) => `  ${k} -> ${v}`).join("\n") +
          "\n",
      );
      */
      //
      // result_keys_to_origins_map = not our subsets
      // this._m_kex_keys_to_origins_map = our subsets
      //

      {
        if (this.aggregate_part_origins.size() !== 0) {
          throw new Error("aggregate_part_origins is not empty");
        }
        result_keys_to_origins_map.forEach((publicKey, origins) => {
          const coeff_key = coeff_keys.get(array_to_hex(publicKey));
          if (!coeff_key) {
            throw new Error("Internal error: coeff_key not found");
          }
          const key = hex_to_array(coeff_key);
          this.aggregate_part_origins.set(key, origins);
        });
        if (this._m_signers.length > this._m_threshold) {
          this._m_kex_keys_to_origins_map.forEach((publicKey, origins) => {
            const coeff_key = coeff_keys.get(array_to_hex(publicKey));
            if (!coeff_key) {
              throw new Error("Internal error: coeff_key not found");
            }
            const key = hex_to_array(coeff_key);
            this.aggregate_part_origins.set(key, origins);
          });
        } else {
          // If threshold == signers count, then every subset is one signers
          if (this._m_multisig_privkeys.length !== 1) {
            throw new Error("Internal error: Unexpected privkeys count");
          }
          this.aggregate_part_origins.set(
            privKeyToPubKey(this._m_multisig_privkeys[0]),
            []
          );
        }

        this.validate_aggregate_part_origins();
      }

      // no longer need the account's pubkeys saved for this round (they were only used to build exclude_pubkeys)
      // TODO: record [pre-aggregation pubkeys : origins] map for aggregation-style signing
      this._m_kex_keys_to_origins_map.clear();

      next_msg_keys.push(this.m_multisig_pubkey);
      if (!this._m_common_pubkey) {
        throw new Error("m_common_pubkey is not set");
      }
      next_msg_keys.push(this._m_common_pubkey);
    } else if (this._m_kex_rounds_complete + 2 == kex_rounds_required) {
      // one more round (must send/receive one more set of kex msgs)
      // - at this point, have local signer's pre-aggregation private key shares of the final address

      // result keys are the local signer's DH derivations for the next round

      // derivations are shared secrets between each group of N - M + 1 signers of which the local account is a member
      // - convert them to private keys: multisig_key = H(derivation)
      // - note: shared key = multisig_key[i]*G is recorded in the kex msg for sending to other participants
      //   instead of the original 'derivation' value (which MUST be kept secret!)
      this._m_multisig_privkeys.length = 0;

      this._m_kex_keys_to_origins_map.clear();

      result_keys_to_origins_map.forEach((key, origins) => {
        // multisig_privkey = H(derivation)
        // derived pubkey = multisig_key * G
        const { derived_pubkey_out: derived_pubkey, blinded_skey } =
          calculate_multisig_keypair_from_derivation(key);
        this._m_multisig_privkeys.push(blinded_skey);

        // save the account's kex key mappings for this round [derived pubkey : other signers who will have the same key]
        this._m_kex_keys_to_origins_map.set(derived_pubkey, origins);

        // save keys that should be recommended to other signers
        // - The keys multisig_key*G are sent to other participants in the message, so they can be used to produce the final
        //   multisig key via generate_multisig_spend_public_key().
        next_msg_keys.push(derived_pubkey);
      });
    } //(m_kex_rounds_complete + 3 <= kex_rounds_required)
    else {
      // next round is an 'intermediate' key exchange round, so there is nothing special to do here

      // save keys that should be recommended to other signers
      // - Send this round's DH derivations to other participants, who will make more DH derivations for the following round.

      result_keys_to_origins_map.forEach((key, origins) => {
        next_msg_keys.push(key);
      });

      // save the account's kex keys for this round [DH derivation : other signers who should have the same derivation]
      this._m_kex_keys_to_origins_map = result_keys_to_origins_map;
    }

    // a full set of msgs has been collected and processed, so the 'round is complete'
    this._m_kex_rounds_complete++;

    // make next round's message (or reproduce the post-kex verification round if kex is complete)
    /** @type {MultisigMessage} */

    this._m_next_round_kex_message = packMultisigMessage(
      multisig_kex_msg(
        (this._m_kex_rounds_complete > kex_rounds_required
          ? kex_rounds_required
          : this._m_kex_rounds_complete) + 1,
        this._m_base_pubkey,
        next_msg_keys
      ),
      this._m_base_privkey
    );
  }

  _m_next_round_kex_message = "";

  _get_kex_exclude_pubkeys() {
    if (this._m_kex_rounds_complete === 0) {
      return [this._m_base_pubkey];
    } else {
      if (!this._m_kex_keys_to_origins_map) {
        throw new Error("Unexpected: Need m_kex_keys_to_origins_map");
      }
      return [...this._m_kex_keys_to_origins_map.keys()];
    }
  }

  /**
   *
   * @param {number} threshold
   * @param {Key[]} signers
   * @param {MultisigMessage1[]} expanded_msgs_round1
   */
  _initialize_kex(threshold, signers, expanded_msgs_round1) {
    this._set_multisig_config(threshold, signers);
    this.kex_update_impl(expanded_msgs_round1, false);
  }

  /** @type {Key[]} */
  _m_signers = [];

  /** @type {Key[] | null} */
  _m_signers_viewkeys = null;

  /** @type {Key | null} */
  _m_common_privkey = null;
  /** @type {Key | null} */
  _m_common_pubkey = null;

  /**
   * @param {number} threshold
   * @param {Key[]} signers
   */
  _set_multisig_config(threshold, signers) {
    CHECK_AND_ASSERT_THROW_MES(
      threshold > 0 && threshold <= signers.length,
      "multisig account: tried to set invalid threshold."
    );
    CHECK_AND_ASSERT_THROW_MES(
      signers.length >= 2 && signers.length <= MULTISIG_MAX_SIGNERS,
      "multisig account: tried to set invalid number of signers."
    );

    for (const signer of signers) {
      if (!isInMainSubgroup(signer)) {
        throw new Error(
          "multisig account: tried to set signers, but a signer pubkey is invalid."
        );
      }
      if (are_equal(signer, ZERO_POINT)) {
        throw new Error(
          "multisig account: tried to set signers, but a signer pubkey is invalid."
        );
      }
      if (are_equal(signer, ZERO_SCALAR)) {
        throw new Error(
          "multisig account: tried to set signers, but a signer pubkey is invalid."
        );
      }
      if (signers.filter((s) => are_equal(s, signer)).length > 1) {
        throw new Error(
          "multisig account: tried to set signers, but a signer pubkey is duplicated."
        );
      }
    }

    // own pubkey should be in signers list
    CHECK_AND_ASSERT_THROW_MES(
      signers.find((s) => are_equal(s, this._m_base_pubkey)) != undefined,
      "multisig account: tried to set signers, but did not find the account's base pubkey in signer list."
    );

    this._m_signers = signers.slice().sort((a, b) => key_compare(a, b));
    this._m_threshold = threshold;
  }
  /**
   * @param {MultisigMessage[]} msgs
   * @param {number} kex_rounds_required
   */
  _initialize_kex_update(msgs, kex_rounds_required) {
    // initialization is only needed during the first round
    if (this._m_kex_rounds_complete > 0) {
      return;
    }

    // the first round of kex msgs will contain each participant's base pubkeys and ancillary privkeys, so we prepare
    //    them here

    const msgs1 = msgs.map((m) => {
      if (!m.isRound1) {
        throw new Error("Expected round 1 message");
      }
      return m;
    });

    const participant_base_common_privkeys = msgs1.map((m) => m.privViewKey);

    // collect participants' base common privkey shares

    this._m_common_privkey = make_multisig_common_privkey(
      participant_base_common_privkeys
    );
    this._m_common_pubkey = privKeyToPubKey(this._m_common_privkey);

    if (kex_rounds_required === 1) {
      this._m_multisig_privkeys.length = 0;
      this._m_multisig_privkeys.push(this._m_base_privkey);
    }
  }

  account_is_active() {
    return this._m_kex_rounds_complete > 0;
  }

  /**
   * @param {string[]} kex_messages
   */
  exchange_multisig_keys(kex_messages) {
    if (this.get_multisig_status().is_ready) {
      throw new Error("Multisig account is already fully set up.");
    }

    if (kex_messages.length == 0) {
      CHECK_AND_ASSERT_THROW_MES(
        this.main_kex_rounds_done(),
        "Exchange multisig keys: there are no kex messages but the main kex rounds are not done."
      );

      return this.get_next_kex_round_msg();
    }

    const expanded_msgs = kex_messages.map((msg) =>
      unpackMultisigMessageRoundN(msg)
    );

    this.kex_update(expanded_msgs, false);

    if (this.multisig_is_ready()) {
      // console.info("Multisig account is now fully set up.");

      const keys = this.m_keys;
      const addr = encodeAddress(
        keys.m_account_address.m_spend_public_key,
        keys.m_account_address.m_view_public_key
      );
      return addr;
    } else {
      return this.get_next_kex_round_msg();
    }
  }

  multisig_is_ready() {
    if (this.main_kex_rounds_done()) {
      return (
        this._m_kex_rounds_complete >=
        multisig_setup_rounds_required(
          this._m_signers.length,
          this._m_threshold
        )
      );
    } else {
      return false;
    }
  }

  /**
   *
   * @param {MultisigMessageN[]} expanded_msgs
   * @param {boolean} force_update_use_with_caution
   */
  kex_update(expanded_msgs, force_update_use_with_caution) {
    this.kex_update_impl(expanded_msgs, force_update_use_with_caution);
  }
  /**
   *
   * @param {MultisigMessage[]} expanded_msgs
   * @param {boolean} incomplete_signer_set
   */
  kex_update_impl(expanded_msgs, incomplete_signer_set) {
    check_messages_round(expanded_msgs, this._m_kex_rounds_complete + 1);

    const kex_rounds_required = multisig_kex_rounds_required(
      this._m_signers.length,
      this._m_threshold
    );

    CHECK_AND_ASSERT_THROW_MES(
      kex_rounds_required > 0,
      "Multisig kex rounds required unexpectedly 0."
    );
    CHECK_AND_ASSERT_THROW_MES(
      this._m_kex_rounds_complete < kex_rounds_required + 1,
      "Multisig kex has already completed all required rounds (including post-kex verification)."
    );

    this._initialize_kex_update(expanded_msgs, kex_rounds_required);
    const result_keys_to_origins_map = multisig_kex_process_round_msgs(
      this._m_base_privkey,
      this._m_base_pubkey,
      this._m_kex_rounds_complete + 1,
      this._m_threshold,
      this._m_signers,
      expanded_msgs,
      this._get_kex_exclude_pubkeys(),
      incomplete_signer_set
    );

    this._finalize_kex_update(kex_rounds_required, result_keys_to_origins_map);
  }

  main_kex_rounds_done() {
    return (
      this._m_kex_rounds_complete >=
      multisig_kex_rounds_required(this._m_signers.length, this._m_threshold)
    );
  }

  /** Wallet method */
  get_multisig_status() {
    const kex_is_done =
      this._m_spend_public_key !== null &&
      this.m_multisig_rounds_passed >=
        multisig_kex_rounds_required(
          this.m_multisig_signers.length,
          this.m_multisig_threshold
        );
    return {
      multisig_is_active: true,
      threshold: this.m_multisig_threshold,
      total: this.m_multisig_signers.length,
      kex_is_done,
      is_ready:
        kex_is_done &&
        this.m_multisig_rounds_passed ==
          multisig_setup_rounds_required(
            this.m_multisig_signers.length,
            this.m_multisig_threshold
          ),
    };
  }

  /**
   * @returns {AccountKeys }
   */
  get m_keys() {
    if (!this._m_spend_public_key) {
      throw new Error("m_spend_public_key is not set");
    }
    if (!this._m_common_privkey) {
      throw new Error("m_common_privkey is not set");
    }

    return {
      m_account_address: {
        m_spend_public_key: this._m_spend_public_key,
        m_view_public_key: privKeyToPubKey(this._m_common_privkey),
      },
      m_spend_secret_key: this.privSpendKey,
      m_view_secret_key: this._m_common_privkey,
      m_multisig_keys: this._m_multisig_privkeys,
    };
  }

  get_multisig_signer_public_key() {
    return privKeyToPubKey(this.m_keys.m_spend_secret_key);
  }

  get_multisig_keys() {
    return this.m_keys.m_multisig_keys;
  }

  signing = {
    /** @type {Key | undefined} */
    r_secret_base: undefined,

    get_nonces_msg_for_message: (
      /** @type {Uint8Array<ArrayBuffer>} */ messageData
    ) => {
      if (!this.signing.r_secret_base) {
        throw new Error("r_secret_base is not set");
      }

      return get_nonces_msg_for_message(
        messageData,
        this.signing.r_secret_base,
        this.pubSpendKey,
        this.privSpendKey
      );
    },
    get_nonces_msg_for_messages: async (
      /** @type {Uint8Array<ArrayBuffer>[]} */ messagesData
    ) => {
      if (messagesData.length < 1) {
        throw new Error("Messages data must have at least one element");
      }
      if (messagesData.length === 1) {
        return this.signing.get_nonces_msg_for_message(messagesData[0]);
      }
      const nonces = await Promise.all(
        messagesData.map((data) =>
          this.signing.get_nonces_msg_for_message(data)
        )
      );
      return "[" + nonces.join(",") + "]";
    },

    get_partial_signature: async (
      /** @type {Uint8Array<ArrayBuffer>} */ messageData,
      /** @type {string[]} */ nonceMsgs
    ) => {
      if (!this.m_multisig_pubkey) {
        throw new Error("m_multisig_pubkey is not set");
      }
      if (!this.signing.r_secret_base) {
        throw new Error("r_secret_base is not set");
      }
      return get_partial_signature(messageData, nonceMsgs, {
        r_secret_base: this.signing.r_secret_base,
        pubSpendKey: this.pubSpendKey,
        privSpendKey: this.privSpendKey,
        m_multisig_pubkey: this.m_multisig_pubkey,
        m_threshold: this._m_threshold,
        m_signers: this._m_signers,
        m_multisig_privkeys: this._m_multisig_privkeys,
        aggregate_part_origins: this.aggregate_part_origins,
      });
    },

    get_partial_signatures: async (
      /** @type {Uint8Array<ArrayBuffer>[]} */ messagesData,
      /** @type {string[]} */ nonceMsgs
    ) => {
      if (messagesData.length < 1) {
        throw new Error("Messages data must have at least one element");
      }
      const indexes = new Array(messagesData.length).fill(0).map((_, i) => i);

      /** @type {string[][]} */
      const nonceMsgsPerMessage = indexes.map(() => []);

      for (let i = 0; i < nonceMsgs.length; i++) {
        const msg = nonceMsgs[i];
        let parsed = JSON.parse(msg);
        if (!Array.isArray(parsed)) {
          if (typeof parsed === "object") {
            // Single message case
            parsed = [parsed];
          } else {
            throw new Error("nonceMsgs[" + i + "] is not an object");
          }
        }

        if (parsed.length !== messagesData.length) {
          throw new Error(
            "nonceMsgs[" + i + "] length does not match messagesData length"
          );
        }
        for (let j = 0; j < parsed.length; j++) {
          if (typeof parsed[j] !== "object") {
            throw new Error("nonceMsgs[" + i + "][" + j + "] is not an object");
          }
          nonceMsgsPerMessage[j].push(JSON.stringify(parsed[j]));
        }
      }

      const partialSignatures = await Promise.all(
        indexes.map((i) =>
          this.signing.get_partial_signature(
            messagesData[i],
            nonceMsgsPerMessage[i]
          )
        )
      );
      if (partialSignatures.length === 1) {
        return partialSignatures[0];
      } else {
        return "[" + partialSignatures.join(",") + "]";
      }
    },

    combine_partial_signatures: (
      /** @type {Uint8Array<ArrayBuffer>} */ messageHash,
      /** @type {string[]} */ partialSignaturesMsgs
    ) => {
      return combine_partial_signatures(
        messageHash,
        partialSignaturesMsgs,
        this._m_threshold
      );
    },

    combine_partial_signatures_for_multiple_messages: (
      /** @type {Uint8Array<ArrayBuffer>[]} */ messagesHashes,
      /** @type {string[]} */ partialSignaturesMsgs
    ) => {
      if (messagesHashes.length < 1) {
        throw new Error("messagesHashes must have at least one element");
      }
      const indexes = new Array(messagesHashes.length).fill(0).map((_, i) => i);

      /** @type {string[][]} */
      const partialSigsPerMessage = indexes.map(() => []);

      for (let i = 0; i < partialSignaturesMsgs.length; i++) {
        const msg = partialSignaturesMsgs[i];
        let parsed = JSON.parse(msg);
        if (!Array.isArray(parsed)) {
          if (typeof parsed === "object") {
            parsed = [parsed];
          } else {
            throw new Error(
              "partialSignaturesMsgs[" + i + "] is not an object"
            );
          }
        }
        if (parsed.length !== messagesHashes.length) {
          throw new Error(
            "partialSignaturesMsgs[" +
              i +
              "] length does not match messagesHashes length"
          );
        }
        for (let j = 0; j < parsed.length; j++) {
          if (typeof parsed[j] !== "object") {
            throw new Error(
              "partialSignaturesMsgs[" + i + "][" + j + "] is not an object"
            );
          }
          partialSigsPerMessage[j].push(JSON.stringify(parsed[j]));
        }
      }

      const fullSignatures = indexes.map((i) =>
        combine_partial_signatures(
          messagesHashes[i],
          partialSigsPerMessage[i],
          this._m_threshold
        )
      );

      return fullSignatures;
    },
  };

  x25519 = {
    get_parital_derived_secrets: (
      /** @type {Uint8Array<ArrayBuffer>} */ emphemeralKey
    ) => {
      if (!this.signing.r_secret_base) {
        throw new Error("r_secret_base is not set");
      }
      return x25519_get_derived_partial_secrets(emphemeralKey, {
        aggregate_part_origins: this.aggregate_part_origins,
        m_multisig_privkeys: this._m_multisig_privkeys,
        privSpendKey: this.privSpendKey,
        r_secret_base: this.signing.r_secret_base,
      });
    },
    join_derived_secrets: (/** @type {string[]} */ partial_derived_secrets) => {
      const expectedPieces = [...this.aggregate_part_origins.keys()];
      return x25519_join_derived_secrets(
        partial_derived_secrets,
        this._m_signers,
        expectedPieces,
        this._m_threshold
      );
    },
  };
}
