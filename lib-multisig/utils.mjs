import { base58decode, base58encode } from "../utils/base58.mjs";
import {
  array_to_bigint_LE,
  array_to_hex,
  bigint_to_array_LE,
  joinBuffers,
} from "../utils/bytes.mjs";
import {
  B,
  ge_frombytes,
  ge_tobytes,
  is_zero,
  L,
  point_add,
  point_power,
  zero4,
} from "../lib-ed25519/ed25519.mjs";
import { randomKeyUnbiased } from "../utils/randomKeyUnbiased.mjs";
import { keccak256_arrays } from "../lib-hashes/keccak.hash_arrays.mjs";
/** @typedef {import("../lib-ed25519/ed25519.types.js").Key} Key */
/** @typedef {import("../lib-ed25519/ed25519.types.js").Point} Point */

/**
 *
 * @param {Key} privKey
 * @returns {Key}
 */
export function privKeyToPubKey(privKey) {
  return ge_tobytes(point_power(B, array_to_bigint_LE(privKey)));
}

/**
 * @param {string} str
 */
export function stringToUint8Array(str) {
  const encoder = new TextEncoder();
  return encoder.encode(str);
}

/**
 *
 * @param {Uint8Array<ArrayBuffer>[]} data
 */
export function hash_to_scalar(data) {
  const hash = keccak256_arrays(data);
  const reduced = array_to_bigint_LE(hash) % L;
  return bigint_to_array_LE(reduced, 32);
}

/**
 * @typedef {{
 *  c: Key,
 *  r: Key,
 * }} Signature

 * @param {Key} data_hash
 * @param {Key} privKey
 * @param {Key} randomInput
 * @returns {Signature | null}
 */
export function generate_signature_with_k(data_hash, privKey, randomInput) {
  const k = array_to_bigint_LE(randomInput);
  if (k === 0n || k >= L) {
    throw new Error("Bad signature scalar");
  }
  const tmp3 = point_power(B, k);
  if (is_zero(tmp3)) {
    return null;
  }
  const s_comm_comm = ge_tobytes(tmp3);
  const pubKey = privKeyToPubKey(privKey);
  const sig_c_unreduced = keccak256_arrays([data_hash, pubKey, s_comm_comm]);
  const sig_c = bigint_to_array_LE(array_to_bigint_LE(sig_c_unreduced) % L, 32);
  const sig_r = sc_mulsub(sig_c, privKey, randomInput);
  return {
    c: sig_c,
    r: sig_r,
  };
}
/**
 *
 * @param {Key} data_hash
 * @param {Key} privKey
 * @returns {Signature}
 */
export function generate_signature(data_hash, privKey) {
  while (true) {
    const k = randomKeyUnbiased();
    const sig = generate_signature_with_k(data_hash, privKey, k);
    if (sig !== null) {
      return sig;
    }
  }
}

/**
 * Returns (c-ab) mod l
 * @param {Key} a
 * @param {Key} b
 * @param {Key} c
 */
export function sc_mulsub(a, b, c) {
  const a_big = array_to_bigint_LE(a);
  const b_big = array_to_bigint_LE(b);
  const c_big = array_to_bigint_LE(c);
  const ab_big = (a_big * b_big) % L;
  const r_big = (c_big + L - ab_big) % L;
  return bigint_to_array_LE(r_big, 32);
}

/**
 * Return (a * b) mod l
 * @param {Key} a
 * @param {Key} b
 */
export function sc_mul(a, b) {
  const a_big = array_to_bigint_LE(a);
  const b_big = array_to_bigint_LE(b);
  const r_big = (a_big * b_big) % L;
  return bigint_to_array_LE(r_big, 32);
}

/**
 * @param {Key} pubKey
 */
export function crypto_check_key(pubKey) {
  // TODO
  return true;
}

/**
 * @param {bigint} scalar
 */
export function crypto_ops_sc_check(scalar) {
  if (scalar <= 0n || scalar >= L) {
    return false;
  }
  return true;
}

/**
 *
 * @param {Key} a
 * @param {Key} b
 */
export function sc_add(a, b) {
  const a_big = array_to_bigint_LE(a);
  const b_big = array_to_bigint_LE(b);
  const r_big = (a_big + b_big) % L;
  return bigint_to_array_LE(r_big, 32);
}

/**
 * @param {bigint} scalar
 */
export function crypto_ops_sc_isnonzero(scalar) {
  return scalar !== 0n;
}

/**
 * r = a * A + b * B
 * B is the Ed25519 base point (x,4/5) with x positive.
 * @param {bigint} a
 * @param {Point} A
 * @param {bigint} b
 */
export function ge_double_scalarmult_base_vartime(a, A, b) {
  const bB = point_power(B, b);
  const aA = point_power(A, a);
  const r = point_add(aA, bB);
  return r;
}

/**
 * @param {Key} data_hash
 * @param {Key} pubKey
 * @param {Signature} sig
 */
export function check_signature(data_hash, pubKey, sig) {
  if (!crypto_check_key(pubKey)) {
    return false;
  }
  const tmp3 = ge_frombytes(pubKey);

  const sig_c_big = array_to_bigint_LE(sig.c);
  const sig_r_big = array_to_bigint_LE(sig.r);
  if (!crypto_ops_sc_check(sig_c_big) || !crypto_ops_sc_check(sig_r_big)) {
    return false;
  }
  if (!crypto_ops_sc_isnonzero(sig_c_big)) {
    return false;
  }
  const tmp2 = ge_double_scalarmult_base_vartime(sig_c_big, tmp3, sig_r_big);

  const buf_com = ge_tobytes(tmp2);
  if (is_zero(tmp2)) {
    return false;
  }
  const c = keccak256_arrays([data_hash, pubKey, buf_com]);
  const c_big = array_to_bigint_LE(c) % L;
  if (c_big === 0n) {
    return false;
  }
  if (c_big !== sig_c_big) {
    return false;
  }

  return true;
}

/**
 *
 * @param {Key} a
 * @param {Key} b
 */
export function are_equal(a, b) {
  if (a.length !== 32) {
    throw new Error(
      `Bad length of first argument, expected 32, got ${a.length}`
    );
  }

  if (b.length !== 32) {
    throw new Error(
      `Bad length of second argument, expected 32, got ${b.length}`
    );
  }

  let result = true;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) {
      result = false;
    }
  }
  return result;
}

/**
 *
 * @param {Key} a
 * @param {Key} b
 */
export function key_compare(a, b) {
  if (a.length !== 32) {
    throw new Error("Bad length, expected 32");
  }

  if (b.length !== 32) {
    throw new Error("Bad length, expected 32");
  }

  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) {
      if (a[i] < b[i]) {
        return -1;
      } else {
        return 1;
      }
    }
  }
  return 0;
}

/**
 *
 * @param {boolean} condition
 * @param {string} message
 */
export function CHECK_AND_ASSERT_THROW_MES(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

/** For JS we can not use return macros, so let's just throw  */
export const CHECK_AND_ASSERT_MES = CHECK_AND_ASSERT_THROW_MES;

/**
 *
 * @param {number} n
 * @param {number} k
 * @returns {number}
 */
export function binomial_coefficient(n, k) {
  if (k < 0 || k > n) {
    throw new Error("Invalid values for n and k");
  }
  if (k === 0 || k === n) {
    return 1;
  }
  return binomial_coefficient(n - 1, k - 1) + binomial_coefficient(n - 1, k);
}

/**
 *
 * @param {number} i
 */
export function write_varint(i) {
  const buf = [];
  /* Make sure that there is one after this */
  while (i >= 0x80) {
    buf.push((i & 0x7f) | 0x80);
    i >>>= 7; /* I should be in multiples of 7, this should just get the next part */
  }
  buf.push(i);
  return new Uint8Array(buf);
}

/**
 * Decode a varint from the start of `buf`.
 * Returns [remainingBuffer, decodedValue].
 *
 * @param {Uint8Array} buf
 * @returns {[Uint8Array<ArrayBuffer>, number]}
 */
export function read_varint(buf) {
  if (buf.length === 0) {
    throw new Error("Buffer is empty");
  }

  let result = 0;
  let shift = 0;
  let i = 0;

  while (true) {
    if (i >= buf.length) {
      throw new Error("Unexpected end of buffer while reading varint");
    }

    const byte = buf[i];
    result |= (byte & 0x7f) << shift;

    if ((byte & 0x80) === 0) {
      // last byte
      return [buf.slice(i + 1), result >>> 0]; // ensure unsigned 32-bit
    }

    shift += 7;
    i++;
  }
}

const mainnet = {
  CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX: 18,
  CRYPTONOTE_PUBLIC_SUBADDRESS_BASE58_PREFIX: 42,
};

/**
 *
 * @param {Key} pubSpendKey
 * @param {Key} pubViewKey
 * @param {number} netbyte
 * @returns {string}
 */
export function encodeAddress(
  pubSpendKey,
  pubViewKey,
  netbyte = mainnet.CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX
) {
  const buf = joinBuffers(write_varint(netbyte), pubSpendKey, pubViewKey);
  const checksum = keccak256_arrays([buf]).slice(0, 4);
  const data = joinBuffers(buf, checksum);
  return base58encode(data);
}

/**
 @param {string} address
 */
export function decodeAddress(address) {
  let buf = base58decode(address);

  const checksum = keccak256_arrays([buf.slice(0, buf.byteLength - 4)]).slice(
    0,
    4
  );
  for (let i = 0; i < 4; i++) {
    if (buf[buf.byteLength - 4 + i] !== checksum[i]) {
      throw new Error("Bad checksum");
    }
  }

  let netbyte;
  [buf, netbyte] = read_varint(buf);
  if (buf.length !== 64 + 4) {
    throw new Error(`Bad address length ${buf.length}`);
  }
  const pubSpendKey = buf.slice(0, 32);
  const pubViewKey = buf.slice(32, 64);
  return { netbyte, pubSpendKey, pubViewKey };
}

/**
 *
 * @param {number} k
 * @param {number} n
 * @returns {number}
 */
export function combinations_count(k, n) {
  if (k > n) {
    throw new Error("k must not be greater than n");
  }

  const c_binomial_coefficient = binomial_coefficient(n, k);

  let c = 1;
  for (let i = 1; i <= k; ++i) {
    c = c * n--;
    c = Math.floor(c / i);
  }

  if (c !== c_binomial_coefficient) {
    throw new Error(
      `Unexpected result n=${n}, k=${k}, c=${c} !== ${c_binomial_coefficient}`
    );
  }

  return c;
}

/**
 * @param {Uint8Array} key
 */
function assertKey(key) {
  if (!(key instanceof Uint8Array)) {
    throw new Error("Key must be a Uint8Array");
  }
  if (key.length !== 32) {
    throw new Error("Key must be 32 bytes");
  }
}
/**
 *
 * @param {Key} key
 */
export function isInMainSubgroup(key) {
  assertKey(key);
  const P = ge_frombytes(key);
  const P2 = point_power(P, L);
  return is_zero(P2);
}

const HASH_KEY_MESSAGE_SIGNING = joinBuffers(
  stringToUint8Array("MoneroMessageSignature"),
  new Uint8Array([0])
);

/**
 *
 * @param {Uint8Array<ArrayBuffer>} message
 * @param {Uint8Array<ArrayBuffer>} pubSpendKey
 * @param {Uint8Array<ArrayBuffer>} pubViewKey
 * @param {0|1} signature_type 0 = spend key, 1 = view key
 * @param {Uint8Array<ArrayBuffer>} privKey
 */
export function signWithAddress(
  message,
  pubSpendKey,
  pubViewKey,
  signature_type,
  privKey
) {
  if (signature_type === 0) {
    CHECK_AND_ASSERT_THROW_MES(
      are_equal(privKeyToPubKey(privKey), pubSpendKey),
      "Bad priv spend key"
    );
  } else if (signature_type === 1) {
    CHECK_AND_ASSERT_THROW_MES(
      are_equal(privKeyToPubKey(privKey), pubViewKey),
      "Bad priv view key"
    );
  } else {
    throw new Error("Bad signature type");
  }

  if (HASH_KEY_MESSAGE_SIGNING.length !== 23) {
    throw new Error("Bad HASH_KEY_MESSAGE_SIGNING length");
  }

  const hash = keccak256_arrays([
    HASH_KEY_MESSAGE_SIGNING,
    pubSpendKey,
    pubViewKey,
    new Uint8Array([signature_type]),
    write_varint(message.length),
    message,
  ]);

  const sig = generate_signature(hash, privKey);
  return "SigV2" + base58encode(joinBuffers(sig.c, sig.r));
}

/**
 * @param {Uint8Array<ArrayBuffer>} message
 * @param {string} address
 * @param {string} signature
 * @returns {"spend" | "view" | "none"}
 */
export function verifyWithAddress(message, address, signature) {
  if (!signature.startsWith("SigV2")) {
    throw new Error("Bad signature prefix");
  }
  const sigbuf = base58decode(signature.slice(5));
  if (sigbuf.length !== 64) {
    throw new Error("Bad signature length");
  }
  const sig = /** @type {const} */ ({
    c: sigbuf.slice(0, 32),
    r: sigbuf.slice(32, 64),
  });
  const { netbyte, pubSpendKey, pubViewKey } = decodeAddress(address);

  for (const i of [0, 1]) {
    const hash = keccak256_arrays([
      HASH_KEY_MESSAGE_SIGNING,
      pubSpendKey,
      pubViewKey,
      new Uint8Array([i]),
      write_varint(message.length),
      message,
    ]);
    if (check_signature(hash, i === 0 ? pubSpendKey : pubViewKey, sig)) {
      return i === 0 ? "spend" : "view";
    }
  }
  return "none";
}

/**
 *
 * @param {Key} k
 */
export function sc_check(k) {
  const int = array_to_bigint_LE(k);
  if (int <= 0n || int >= L) {
    throw new Error(
      `Scalar is not in the valid range: val=${array_to_hex(
        k
      )} max=${array_to_hex(bigint_to_array_LE(L, 32))}`
    );
  }
}
