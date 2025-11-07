/*

This is Monero-style base58 encoding, which differs from Bitcoin-style base58 encoding.

*/

import { array_to_bigint_LE, bigint_to_array_LE } from "./bytes.mjs";

const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const alphabet_size = BigInt(alphabet.length);
const encoded_block_sizes = [0, 2, 3, 5, 6, 7, 9, 10, 11];
const full_block_size = encoded_block_sizes.length - 1;
const full_encoded_block_size = encoded_block_sizes[full_block_size];
const addr_checksum_size = 4;

/**
 *
 * @param {Uint8Array} block
 */
function encode_block(block) {
  const size = block.byteLength;
  if (!(1 <= size && size <= full_block_size)) {
    throw new Error("Invalid block size");
  }

  // We need BigEndian here
  let num = array_to_bigint_LE(new Uint8Array([...block].reverse()));

  let i = BigInt(encoded_block_sizes[size]) - 1n;

  let res = [];
  while (0 < num) {
    const remainder = num % alphabet_size;
    num /= alphabet_size;
    res.unshift(alphabet[Number(remainder)]);
    --i;
  }

  return res.join("").padStart(encoded_block_sizes[size], alphabet[0]);
}

/**
 *
 * @param {Uint8Array} data
 */
export function base58encode(data) {
  if (data.byteLength === 0) {
    return "";
  }

  const full_block_count = Math.floor(data.byteLength / full_block_size);
  const last_block_size = data.byteLength % full_block_size;
  const res_size =
    full_block_count * full_encoded_block_size +
    encoded_block_sizes[last_block_size];

  let res = "";
  for (let i = 0; i < full_block_count; ++i) {
    res =
      res +
      encode_block(data.slice(i * full_block_size, (i + 1) * full_block_size));
  }

  if (0 < last_block_size) {
    res =
      res +
      encode_block(
        data.slice(
          full_block_count * full_block_size,
          full_block_count * full_block_size + last_block_size
        )
      );
  }

  /*{
    let s = "data = {";
    for (let i = 0; i < data.length; i++) {
      s += data[i] + (i === data.length - 1 ? "" : ", ");
    }
    s += "}";
    console.info(s);
  }
    */
  //tools::base58::encode

  if (res.length !== res_size) {
    throw new Error(
      `Unexpected encoded size, got ${res.length}, expected ${res_size}`
    );
  }

  // console.info({ data: [...data].join(", "), res });

  return res;
}

/**
 *
 * @param {string} block
 */
function decode_block(block) {
  const size = block.length;

  const res_size = encoded_block_sizes.indexOf(size);
  if (res_size <= 0) {
    throw new Error("Invalid block size: " + size);
  }

  let res_num = 0n;
  let order = 1n;
  for (let i = size - 1; i >= 0; --i) {
    // console.info({ block, i, char: block[i], size });
    const digit = alphabet.indexOf(block[i]);
    if (digit < 0) {
      throw new Error(
        `Invalid symbol "${block[i]}" at position ${i} in "${block}"`
      );
    }

    const mul128 = order * BigInt(digit);
    if (mul128 > BigInt("0xFFFFFFFFFFFFFFFF")) {
      throw new Error("Overflow");
    }
    const tmp = res_num + mul128;
    if (tmp < res_num) {
      throw new Error("Overflow");
    }

    res_num = tmp;
    order *= alphabet_size; // Never overflows, 58^10 < 2^64
  }

  if (
    res_size < full_block_size &&
    2n ** (8n * BigInt(res_size)) <= BigInt(res_num)
  ) {
    throw new Error("Overflow");
  }

  const out = bigint_to_array_LE(res_num, res_size);
  out.reverse();
  return out;
}

/**
 *
 * @param {string} enc
 * @returns {Uint8Array<ArrayBuffer>}
 */
export function base58decode(enc) {
  if (enc.length === 0) {
    return new Uint8Array(0);
  }

  const full_block_count = Math.floor(enc.length / full_encoded_block_size);
  const last_block_size = enc.length % full_encoded_block_size;
  const last_block_decoded_size = encoded_block_sizes.indexOf(last_block_size);
  if (last_block_decoded_size < 0) {
    throw new Error("Bad base58 string, Invalid enc length");
  }

  const data_size =
    full_block_count * full_block_size + last_block_decoded_size;

  const data = new Uint8Array(data_size);
  data.fill(0);

  for (let i = 0; i < full_block_count; ++i) {
    const b = decode_block(
      enc.slice(
        i * full_encoded_block_size,
        i * full_encoded_block_size + full_encoded_block_size
      )
    );
    data.set(b, i * full_block_size);
  }

  if (0 < last_block_size) {
    const b = decode_block(
      enc.slice(
        full_block_count * full_encoded_block_size,
        full_block_count * full_encoded_block_size + last_block_size
      )
    );
    data.set(b, full_block_count * full_block_size);
  }

  return data;
}
