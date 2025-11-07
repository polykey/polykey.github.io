// Note: ChatGPT-generated!

/**
 * Compute SHA-1 hash of an ArrayBuffer.
 *
 * @param {ArrayBuffer} arrayBuffer - Input data to hash.
 * @returns {ArrayBuffer} A new 20-byte ArrayBuffer containing the SHA-1 digest.
 */
export function sha1(arrayBuffer) {
  const bytes = new Uint8Array(arrayBuffer);
  const originalBitLength = bytes.length * 8;

  // --- 1. Pad message ---
  const withOne = new Uint8Array(bytes.length + 1);
  withOne.set(bytes, 0);
  withOne[bytes.length] = 0x80;

  // Calculate zero padding
  let paddingZeros = (56 - (withOne.length % 64) + 64) % 64;
  const padded = new Uint8Array(withOne.length + paddingZeros + 8);
  padded.set(withOne, 0);

  // Append message length in bits (big-endian 64-bit)
  const dv = new DataView(padded.buffer);
  dv.setUint32(padded.length - 8, Math.floor(originalBitLength / 0x100000000), false);
  dv.setUint32(padded.length - 4, originalBitLength & 0xffffffff, false);

  // --- 2. Initialize hash values ---
  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;

  /** @type {Uint32Array} */
  const w = new Uint32Array(80);

  // --- 3. Process 512-bit chunks ---
  for (let offset = 0; offset < padded.length; offset += 64) {
    // Break chunk into sixteen 32-bit big-endian words
    for (let i = 0; i < 16; i++) {
      const wordOffset = offset + i * 4;
      w[i] =
        (padded[wordOffset] << 24) |
        (padded[wordOffset + 1] << 16) |
        (padded[wordOffset + 2] << 8) |
        padded[wordOffset + 3];
    }
    // Extend to w[16..79]
    for (let i = 16; i < 80; i++) {
      w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;

    for (let i = 0; i < 80; i++) {
      let f, k;
      if (i < 20) {
        f = (b & c) | (~b & d);
        k = 0x5a827999;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 0x6ed9eba1;
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8f1bbcdc;
      } else {
        f = b ^ c ^ d;
        k = 0xca62c1d6;
      }

      const temp = (rotl(a, 5) + f + e + k + w[i]) >>> 0;
      e = d;
      d = c;
      c = rotl(b, 30) >>> 0;
      b = a;
      a = temp;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
  }

  // --- 4. Output (20 bytes) ---
  const out = new ArrayBuffer(20);
  const outView = new DataView(out);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  return out;

  /**
   * Left-rotate a 32-bit integer.
   * @param {number} value - 32-bit integer.
   * @param {number} bits - Number of bits to rotate.
   * @returns {number} Rotated 32-bit integer.
   */
  function rotl(value, bits) {
    return (value << bits) | (value >>> (32 - bits));
  }
}
