/**
 * @param {Uint8Array<ArrayBuffer> | number[]} bytes
 * @returns {bigint}
 */
export function array_to_bigint_BE(bytes) {
  let ret = 0n;
  for (const i of bytes) {
    const bi = BigInt(i);
    ret = ret * 256n + bi;
  }
  return ret;
}

/**
 * @param {Uint8Array<ArrayBuffer>} bytes
 * @returns {bigint}
 */
export function array_to_bigint_LE(bytes) {
  let ret = 0n;
  const byteValues = [...bytes].reverse();
  return array_to_bigint_BE(byteValues);
}

/**
 * @param {bigint} int
 * @returns {Uint8Array<ArrayBuffer>}
 */
export function bigint_to_array_LE(int, minLength = 0) {
  /** @type {number[]} */
  const arr = [];
  while (int > 0n) {
    const digit = int % 256n;
    int = int / 256n;
    arr.push(Number(digit));
  }

  while (arr.length < minLength) {
    arr.push(0);
  }

  return new Uint8Array(arr);
}

/**
 * @param {bigint} int
 * @returns {Uint8Array<ArrayBuffer>}
 */
export function bigint_to_array_BE(int, minLength = 0) {
  const arr = bigint_to_array_LE(int, minLength);
  const bigEndianArr = [...arr].reverse();
  return new Uint8Array(bigEndianArr);
}

/**
 * @param {Uint8Array<ArrayBuffer>} buf
 */
export function array_to_hex(buf) {
  return new Uint8Array(buf).reduce(function (hex, byte) {
    return hex + byte.toString(16).padStart(2, "0");
  }, "");
}

/**
 *
 * @param {string} hex
 * @param {boolean} [isReversed=false]
 * @returns {Uint8Array<ArrayBuffer>}
 */
export function hex_to_array(hex, isReversed = false) {
  const m = hex.replace(/\s|\r|\n|\t/g, "").match(/../g);
  if (!m) {
    throw new Error(`No match!`);
  }
  const values = !isReversed ? m : [...m].reverse();
  return new Uint8Array(values.map((x) => parseInt(x, 16)));
}

/**
 * @param  {...Uint8Array<ArrayBuffer>} buffers
 * @returns {Uint8Array<ArrayBuffer>}
 */
export function joinBuffers(...buffers) {
  const totalLength = buffers.reduce((sum, buf) => sum + buf.length, 0);
  const result = new Uint8Array(totalLength);
  let offset = 0;
  for (const buf of buffers) {
    result.set(buf, offset);
    offset += buf.length;
  }
  return result;
}
