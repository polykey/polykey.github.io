/** @typedef {import("../lib-ed25519/ed25519.types.js").Key} Key */

/**
 * @typedef {{
 *  isRound1: true,
 *  round: 1,
 *  m_signing_pubkey: Key,
 *  privViewKey: Key,
 * }} MultisigMessage1
 */
/**
 * @typedef {{
 *  isRound1: false,
 *  round: number,
 *  m_signing_pubkey: Key,
 *  m_msg_pubkeys: Key[],
 * }} MultisigMessageN
 */

import { ZERO_POINT, ZERO_SCALAR } from "../lib-ed25519/utils.mjs";
import { keccak256_arrays } from "../lib-hashes/keccak.hash_arrays.mjs";
import { base58decode, base58encode } from "../utils/base58.mjs";
import { joinBuffers } from "../utils/bytes.mjs";
import {
  are_equal,
  check_signature,
  generate_signature,
  isInMainSubgroup,
  privKeyToPubKey,
  read_varint,
  stringToUint8Array,
  write_varint,
} from "./utils.mjs";

/**
 * @typedef {MultisigMessage1 | MultisigMessageN} MultisigMessage
 */

const round1magic = "MultisigxV2R1";
const round1magicbuf = stringToUint8Array(round1magic);

const roundNmagic = "MultisigxV2Rn";
const roundNmagicbuf = stringToUint8Array(roundNmagic);

/**
 *
 * @param {number} round
 */
function roundToBuf(round) {
  const buf = new Uint8Array(4).fill(0);
  buf[0] = round & 0xff;
  buf[1] = (round >> 8) & 0xff;
  buf[2] = (round >> 16) & 0xff;
  buf[3] = (round >> 24) & 0xff;
  return buf;
}

/**
 *
 * @param {Key} pubSpendKey
 * @param {Key} privViewKey
 */
function getRound1SigHash(pubSpendKey, privViewKey) {
  const msgSigData = joinBuffers(
    round1magicbuf,
    roundToBuf(1),
    pubSpendKey,
    privViewKey
  );

  const msgSigHash = keccak256_arrays([msgSigData]);
  return msgSigHash;
}

/**
 * @param {number} round
 * @param {Key} pubSpendKey
 * @param {Key[]} msg_pubkeys
 */
function getRoundNSigHash(round, pubSpendKey, msg_pubkeys) {
  if (round < 2) {
    throw new Error("Round number must be >= 2");
  }
  const msgSigData = joinBuffers(
    roundNmagicbuf,
    roundToBuf(round),
    pubSpendKey,
    ...msg_pubkeys
  );

  const msgSigHash = keccak256_arrays([msgSigData]);
  return msgSigHash;
}

/**
 *
 * @param {MultisigMessage} msg
 * @param {Key} privSpendKeyForMessageSigning
 */
export function packMultisigMessage(msg, privSpendKeyForMessageSigning) {
  if (!msg.isRound1) {
    const msgSigHash = getRoundNSigHash(
      msg.round,
      msg.m_signing_pubkey,
      msg.m_msg_pubkeys
    );
    const sig = generate_signature(msgSigHash, privSpendKeyForMessageSigning);

    const msgRaw = joinBuffers(
      write_varint(msg.round),
      write_varint(msg.m_msg_pubkeys.length),
      ...msg.m_msg_pubkeys,
      msg.m_signing_pubkey,
      sig.c,
      sig.r
    );
    const str = roundNmagic + base58encode(msgRaw);

    return str;
  } else {
    const msgSigHash = getRound1SigHash(msg.m_signing_pubkey, msg.privViewKey);
    // console.info("msgSigHash", array_to_hex(msgSigHash), msgSigHash);
    const sig = generate_signature(msgSigHash, privSpendKeyForMessageSigning);
    // console.info("sig", sig, array_to_hex(sig.c), array_to_hex(sig.r));

    // Note: order is different because of serialization in Monero. And no kex round for 1st round
    const str =
      round1magic +
      base58encode(
        joinBuffers(msg.privViewKey, msg.m_signing_pubkey, sig.c, sig.r)
      );

    return str;
  }
}

/**
 * @param {string} str
 * @returns {MultisigMessage1}
 */
export function unpackMultisigMessageRound1(str) {
  if (!str.startsWith(round1magic)) {
    throw new Error("Bad magic");
  }
  const buf = base58decode(str.slice(round1magic.length));
  if (buf.length !== 32 + 32 + 32 + 32) {
    console.error("Bad length: " + str);
    throw new Error("Bad length: " + buf.length);
  }
  const privViewKey = buf.slice(0, 32);
  const m_signing_pubkey = buf.slice(32, 64);
  const sig_c = buf.slice(64, 96);
  const sig_r = buf.slice(96, 128);
  const msgSigHash = getRound1SigHash(m_signing_pubkey, privViewKey);

  if (!check_signature(msgSigHash, m_signing_pubkey, { c: sig_c, r: sig_r })) {
    throw new Error("Bad signature");
  }

  if (!isInMainSubgroup(m_signing_pubkey)) {
    throw new Error("Invalid signing public key: small order point");
  }
  if (are_equal(m_signing_pubkey, ZERO_POINT)) {
    throw new Error("Invalid signing public key: zero point");
  }
  if (are_equal(m_signing_pubkey, ZERO_SCALAR)) {
    throw new Error("Invalid signing public key: zero scalar");
  }

  return {
    isRound1: true,
    round: 1,
    m_signing_pubkey,
    privViewKey,
  };
}

/**
 * @param {string} str
 * @returns {MultisigMessageN}
 */
export function unpackMultisigMessageRoundN(str) {
  if (!str.startsWith(roundNmagic)) {
    throw new Error("Bad magic");
  }
  let buf = base58decode(str.slice(roundNmagic.length));
  let round;
  [buf, round] = read_varint(buf);
  if (round < 2) {
    throw new Error("Round number must be >= 2");
  }
  let numKeys;
  [buf, numKeys] = read_varint(buf);
  if (numKeys === 0) {
    throw new Error("numKeys must be > 0");
  }

  if (buf.byteLength !== numKeys * 32 + 32 + 32 + 32) {
    console.error(
      "Bad length after varints: " +
        str +
        " expected " +
        (numKeys * 32 + 32 + 32 + 32) +
        " got " +
        buf.length
    );
  }
  const m_msg_pubkeys = [];
  for (let i = 0; i < numKeys; i++) {
    m_msg_pubkeys.push(buf.slice(0, 32));
    buf = buf.slice(32);
  }

  const m_signing_pubkey = buf.slice(0, 32);
  buf = buf.slice(32);
  const sig_c = buf.slice(0, 32);
  buf = buf.slice(32);
  const sig_r = buf.slice(0, 32);
  buf = buf.slice(32);

  if (buf.length !== 0) {
    throw new Error("Bad length at the end");
  }

  if (!isInMainSubgroup(m_signing_pubkey)) {
    throw new Error("Invalid signing public key: small order point");
  }
  if (are_equal(m_signing_pubkey, ZERO_POINT)) {
    throw new Error("Invalid signing public key: zero point");
  }
  if (are_equal(m_signing_pubkey, ZERO_SCALAR)) {
    throw new Error("Invalid signing public key: zero scalar");
  }

  for (const pk of m_msg_pubkeys) {
    if (!isInMainSubgroup(pk)) {
      throw new Error("Invalid message public key: small order point");
    }
    if (are_equal(pk, ZERO_POINT)) {
      throw new Error("Invalid signing public key: zero point");
    }
    if (are_equal(pk, ZERO_SCALAR)) {
      throw new Error("Invalid signing public key: zero scalar");
    }
  }

  const msgSigHash = getRoundNSigHash(round, m_signing_pubkey, m_msg_pubkeys);

  if (!check_signature(msgSigHash, m_signing_pubkey, { c: sig_c, r: sig_r })) {
    throw new Error("Bad signature");
  }

  return {
    isRound1: false,
    round,
    m_signing_pubkey,
    m_msg_pubkeys,
  };
}

/**
 *
 * @param {MultisigMessage} expanded_msg
 * @returns {asserts expanded_msg is MultisigMessageN}
 */
export function assertMultisigMessagenN(expanded_msg) {
  if (expanded_msg.isRound1) {
    throw new Error("Not round N");
  }
}
/**
 *
 * @param {MultisigMessage} expanded_msg
 * @returns {asserts expanded_msg is MultisigMessage1}
 */
export function assertMultisigMessagen1(expanded_msg) {
  if (!expanded_msg.isRound1) {
    throw new Error("Not round N");
  }
}

/**
 *
 * @param {number} round
 * @param {Key} m_signing_pubkey
 * @param {Key[]} m_msg_pubkeys
 * @param {Key} [msg_privkey]
 * @returns {MultisigMessage}
 */
export function multisig_kex_msg(
  round,
  m_signing_pubkey,
  m_msg_pubkeys,
  msg_privkey = undefined
) {
  if (round === 1) {
    if (!msg_privkey) {
      throw new Error("msg_privkey is required for round 1");
    }
    return {
      isRound1: true,
      round: 1,
      m_signing_pubkey,
      privViewKey: msg_privkey,
    };
  } else {
    return {
      isRound1: false,
      round: round,
      m_signing_pubkey,
      m_msg_pubkeys: m_msg_pubkeys,
    };
  }
}
