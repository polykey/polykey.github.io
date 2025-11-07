/**
 * Compute SHA-512 hash of an ArrayBuffer.
 *
 * @param {ArrayBuffer} arrayBuffer - Input data to hash.
 * @returns {ArrayBuffer} 64-byte ArrayBuffer with the SHA-512 digest.
 */
export function sha512(arrayBuffer) {
  const bytes = new Uint8Array(arrayBuffer);
  const byteLen = bytes.length;
  const bitLen = byteLen * 8;

  // --- 1. Padding ---
  // SHA-512 works with 1024-bit (128-byte) blocks
  // Message = original || 0x80 || zeroes || 128-bit length
  const withOne = new Uint8Array(byteLen + 1);
  withOne.set(bytes, 0);
  withOne[byteLen] = 0x80;

  const rem = withOne.length % 128;
  const padZeros = rem <= 112 ? 112 - rem : 112 + 128 - rem;

  const padded = new Uint8Array(withOne.length + padZeros + 16); // +16 for 128-bit length
  padded.set(withOne, 0);

  // Append length: high 64 bits + low 64 bits (big-endian)
  // Our message is < 2^64 bits, so high part is zero.
  const dv = new DataView(padded.buffer);
  // high 64 bits = 0
  dv.setUint32(padded.length - 16, 0, false);
  dv.setUint32(padded.length - 12, 0, false);
  // low 64 bits = bitLen
  const bitLenHi = Math.floor(bitLen / 0x100000000);
  const bitLenLo = bitLen >>> 0;
  dv.setUint32(padded.length - 8, bitLenHi, false);
  dv.setUint32(padded.length - 4, bitLenLo, false);

  // --- 2. Initial hash values (SHA-512) ---
  // Each is 64-bit as (hi, lo)
  let h0h = 0x6a09e667,
    h0l = 0xf3bcc908;
  let h1h = 0xbb67ae85,
    h1l = 0x84caa73b;
  let h2h = 0x3c6ef372,
    h2l = 0xfe94f82b;
  let h3h = 0xa54ff53a,
    h3l = 0x5f1d36f1;
  let h4h = 0x510e527f,
    h4l = 0xade682d1;
  let h5h = 0x9b05688c,
    h5l = 0x2b3e6c1f;
  let h6h = 0x1f83d9ab,
    h6l = 0xfb41bd6b;
  let h7h = 0x5be0cd19,
    h7l = 0x137e2179;

  // Message schedule: 80 words of 64 bits → store as two 32-bit ints each
  /** @type {number[]} */
  const W = new Array(160); // [w0_hi,w0_lo, w1_hi,w1_lo, ...]
  for (let i = 0; i < 160; i++) W[i] = 0;

  // --- 3. Process blocks ---
  for (let offset = 0; offset < padded.length; offset += 128) {
    // 3.1. Prepare message schedule
    for (let i = 0; i < 16; i++) {
      const base = offset + i * 8;
      const hi =
        (padded[base] << 24) |
        (padded[base + 1] << 16) |
        (padded[base + 2] << 8) |
        padded[base + 3];
      const lo =
        (padded[base + 4] << 24) |
        (padded[base + 5] << 16) |
        (padded[base + 6] << 8) |
        padded[base + 7];
      W[i * 2] = hi >>> 0;
      W[i * 2 + 1] = lo >>> 0;
    }

    for (let i = 16; i < 80; i++) {
      const i2 = i * 2;
      // s0 = (ROTR1(w[i-15]) ^ ROTR8(w[i-15]) ^ SHR7(w[i-15]))
      const [s0h, s0l] = smallSigma0(W[(i - 15) * 2], W[(i - 15) * 2 + 1]);
      // s1 = (ROTR19(w[i-2]) ^ ROTR61(w[i-2]) ^ SHR6(w[i-2]))
      const [s1h, s1l] = smallSigma1(W[(i - 2) * 2], W[(i - 2) * 2 + 1]);

      const [t1h, t1l] = add64_4(
        W[(i - 16) * 2],
        W[(i - 16) * 2 + 1],
        s0h,
        s0l,
        W[(i - 7) * 2],
        W[(i - 7) * 2 + 1],
        s1h,
        s1l,
      );
      W[i2] = t1h;
      W[i2 + 1] = t1l;
    }

    // 3.2. Working variables
    let ah = h0h,
      al = h0l;
    let bh = h1h,
      bl = h1l;
    let ch = h2h,
      cl = h2l;
    let dh = h3h,
      dl = h3l;
    let eh = h4h,
      el = h4l;
    let fh = h5h,
      fl = h5l;
    let gh = h6h,
      gl = h6l;
    let hh = h7h,
      hl = h7l;

    // 3.3. 80 rounds
    for (let i = 0; i < 80; i++) {
      const [S1h, S1l] = bigSigma1(eh, el);
      const [chh, chl] = Ch(eh, el, fh, fl, gh, gl);
      const Ki2 = i * 2;
      const [t1h, t1l] = add64_5(
        hh,
        hl,
        S1h,
        S1l,
        chh,
        chl,
        K[Ki2],
        K[Ki2 + 1],
        W[Ki2],
        W[Ki2 + 1],
      );
      const [S0h, S0l] = bigSigma0(ah, al);
      const [majh, majl] = Maj(ah, al, bh, bl, ch, cl);

      const [t2h, t2l] = add64(S0h, S0l, majh, majl);

      // update vars
      hh = gh;
      hl = gl;
      gh = fh;
      gl = fl;
      fh = eh;
      fl = el;

      const [newEh, newEl] = add64(dh, dl, t1h, t1l);
      eh = newEh;
      el = newEl;

      dh = ch;
      dl = cl;
      ch = bh;
      cl = bl;
      bh = ah;
      bl = al;

      const [newAh, newAl] = add64(t1h, t1l, t2h, t2l);
      ah = newAh;
      al = newAl;
    }

    // 3.4. Add to hash
    [h0h, h0l] = add64(h0h, h0l, ah, al);
    [h1h, h1l] = add64(h1h, h1l, bh, bl);
    [h2h, h2l] = add64(h2h, h2l, ch, cl);
    [h3h, h3l] = add64(h3h, h3l, dh, dl);
    [h4h, h4l] = add64(h4h, h4l, eh, el);
    [h5h, h5l] = add64(h5h, h5l, fh, fl);
    [h6h, h6l] = add64(h6h, h6l, gh, gl);
    [h7h, h7l] = add64(h7h, h7l, hh, hl);
  }

  // --- 4. Output: 64 bytes ---
  const out = new ArrayBuffer(64);
  const outView = new DataView(out);
  outView.setUint32(0, h0h, false);
  outView.setUint32(4, h0l, false);
  outView.setUint32(8, h1h, false);
  outView.setUint32(12, h1l, false);
  outView.setUint32(16, h2h, false);
  outView.setUint32(20, h2l, false);
  outView.setUint32(24, h3h, false);
  outView.setUint32(28, h3l, false);
  outView.setUint32(32, h4h, false);
  outView.setUint32(36, h4l, false);
  outView.setUint32(40, h5h, false);
  outView.setUint32(44, h5l, false);
  outView.setUint32(48, h6h, false);
  outView.setUint32(52, h6l, false);
  outView.setUint32(56, h7h, false);
  outView.setUint32(60, h7l, false);

  return out;
}

/**
 * Add two 64-bit numbers (a_hi,a_lo) + (b_hi,b_lo).
 * @param {number} ah
 * @param {number} al
 * @param {number} bh
 * @param {number} bl
 * @returns {[number, number]} [hi, lo]
 */
function add64(ah, al, bh, bl) {
  const lo = (al >>> 0) + (bl >>> 0);
  const carry = lo >= 0x100000000 ? 1 : 0;
  const hi = (ah >>> 0) + (bh >>> 0) + carry;
  return [hi >>> 0, lo >>> 0];
}

/**
 * Add five 64-bit numbers.
 * (a + b + c + d + e)
 * @param {number} ah
 * @param {number} al
 * @param {number} bh
 * @param {number} bl
 * @param {number} ch
 * @param {number} cl
 * @param {number} dh
 * @param {number} dl
 * @param {number} eh
 * @param {number} el
 * @returns {[number, number]}
 */
function add64_5(ah, al, bh, bl, ch, cl, dh, dl, eh, el) {
  const [r1h, r1l] = add64(ah, al, bh, bl);
  const [r2h, r2l] = add64(r1h, r1l, ch, cl);
  const [r3h, r3l] = add64(r2h, r2l, dh, dl);
  return add64(r3h, r3l, eh, el);
}

/**
 * Add four 64-bit numbers.
 * @param {number} ah
 * @param {number} al
 * @param {number} bh
 * @param {number} bl
 * @param {number} ch
 * @param {number} cl
 * @param {number} dh
 * @param {number} dl
 * @returns {[number, number]}
 */
function add64_4(ah, al, bh, bl, ch, cl, dh, dl) {
  const [r1h, r1l] = add64(ah, al, bh, bl);
  const [r2h, r2l] = add64(r1h, r1l, ch, cl);
  return add64(r2h, r2l, dh, dl);
}

/**
 * Rotate-right a 64-bit number by n bits.
 * @param {number} h - high 32
 * @param {number} l - low 32
 * @param {number} n - number of bits [1..63]
 * @returns {[number, number]} rotated [hi, lo]
 */
function rotr64(h, l, n) {
  if (n === 32) {
    return [l, h];
  } else if (n < 32) {
    return [(h >>> n) | (l << (32 - n)), (l >>> n) | (h << (32 - n))];
  } else {
    n = n - 32;
    return [(l >>> n) | (h << (32 - n)), (h >>> n) | (l << (32 - n))];
  }
}

/**
 * Logical right shift of 64-bit number.
 * @param {number} h
 * @param {number} l
 * @param {number} n
 * @returns {[number, number]}
 */
function shr64(h, l, n) {
  if (n === 0) return [h, l];
  if (n < 32) {
    return [h >>> n, (l >>> n) | (h << (32 - n))];
  } else if (n === 32) {
    return [0, h];
  } else {
    return [0, h >>> (n - 32)];
  }
}

/**
 * SHA-512 big sigma0: ROTR28(x) ^ ROTR34(x) ^ ROTR39(x)
 * @param {number} h
 * @param {number} l
 * @returns {[number, number]}
 */
function bigSigma0(h, l) {
  const r28 = rotr64(h, l, 28);
  const r34 = rotr64(h, l, 34);
  const r39 = rotr64(h, l, 39);
  return [r28[0] ^ r34[0] ^ r39[0], r28[1] ^ r34[1] ^ r39[1]];
}

/**
 * SHA-512 big sigma1: ROTR14(x) ^ ROTR18(x) ^ ROTR41(x)
 * @param {number} h
 * @param {number} l
 * @returns {[number, number]}
 */
function bigSigma1(h, l) {
  const r14 = rotr64(h, l, 14);
  const r18 = rotr64(h, l, 18);
  const r41 = rotr64(h, l, 41);
  return [r14[0] ^ r18[0] ^ r41[0], r14[1] ^ r18[1] ^ r41[1]];
}

/**
 * SHA-512 small sigma0: ROTR1(x) ^ ROTR8(x) ^ SHR7(x)
 * @param {number} h
 * @param {number} l
 * @returns {[number, number]}
 */
function smallSigma0(h, l) {
  const r1 = rotr64(h, l, 1);
  const r8 = rotr64(h, l, 8);
  const s7 = shr64(h, l, 7);
  return [r1[0] ^ r8[0] ^ s7[0], r1[1] ^ r8[1] ^ s7[1]];
}

/**
 * SHA-512 small sigma1: ROTR19(x) ^ ROTR61(x) ^ SHR6(x)
 * @param {number} h
 * @param {number} l
 * @returns {[number, number]}
 */
function smallSigma1(h, l) {
  const r19 = rotr64(h, l, 19);
  const r61 = rotr64(h, l, 61);
  const s6 = shr64(h, l, 6);
  return [r19[0] ^ r61[0] ^ s6[0], r19[1] ^ r61[1] ^ s6[1]];
}

/**
 * Choice: (e & f) ^ (~e & g)
 * @param {number} eh
 * @param {number} el
 * @param {number} fh
 * @param {number} fl
 * @param {number} gh
 * @param {number} gl
 * @returns {[number, number]}
 */
function Ch(eh, el, fh, fl, gh, gl) {
  return [(eh & fh) ^ (~eh & gh), (el & fl) ^ (~el & gl)];
}

/**
 * Majority: (a & b) ^ (a & c) ^ (b & c)
 * @param {number} ah
 * @param {number} al
 * @param {number} bh
 * @param {number} bl
 * @param {number} ch
 * @param {number} cl
 * @returns {[number, number]}
 */
function Maj(ah, al, bh, bl, ch, cl) {
  return [(ah & bh) ^ (ah & ch) ^ (bh & ch), (al & bl) ^ (al & cl) ^ (bl & cl)];
}

/**
 * SHA-512 constants K[0..79], each 64-bit (hi, lo)
 * @type {number[]}
 */
const K = [
  0x428a2f98, 0xd728ae22, 0x71374491, 0x23ef65cd, 0xb5c0fbcf, 0xec4d3b2f, 0xe9b5dba5, 0x8189dbbc,
  0x3956c25b, 0xf348b538, 0x59f111f1, 0xb605d019, 0x923f82a4, 0xaf194f9b, 0xab1c5ed5, 0xda6d8118,
  0xd807aa98, 0xa3030242, 0x12835b01, 0x45706fbe, 0x243185be, 0x4ee4b28c, 0x550c7dc3, 0xd5ffb4e2,
  0x72be5d74, 0xf27b896f, 0x80deb1fe, 0x3b1696b1, 0x9bdc06a7, 0x25c71235, 0xc19bf174, 0xcf692694,
  0xe49b69c1, 0x9ef14ad2, 0xefbe4786, 0x384f25e3, 0x0fc19dc6, 0x8b8cd5b5, 0x240ca1cc, 0x77ac9c65,
  0x2de92c6f, 0x592b0275, 0x4a7484aa, 0x6ea6e483, 0x5cb0a9dc, 0xbd41fbd4, 0x76f988da, 0x831153b5,
  0x983e5152, 0xee66dfab, 0xa831c66d, 0x2db43210, 0xb00327c8, 0x98fb213f, 0xbf597fc7, 0xbeef0ee4,
  0xc6e00bf3, 0x3da88fc2, 0xd5a79147, 0x930aa725, 0x06ca6351, 0xe003826f, 0x14292967, 0x0a0e6e70,
  0x27b70a85, 0x46d22ffc, 0x2e1b2138, 0x5c26c926, 0x4d2c6dfc, 0x5ac42aed, 0x53380d13, 0x9d95b3df,
  0x650a7354, 0x8baf63de, 0x766a0abb, 0x3c77b2a8, 0x81c2c92e, 0x47edaee6, 0x92722c85, 0x1482353b,
  0xa2bfe8a1, 0x4cf10364, 0xa81a664b, 0xbc423001, 0xc24b8b70, 0xd0f89791, 0xc76c51a3, 0x0654be30,
  0xd192e819, 0xd6ef5218, 0xd6990624, 0x5565a910, 0xf40e3585, 0x5771202a, 0x106aa070, 0x32bbd1b8,
  0x19a4c116, 0xb8d2d0c8, 0x1e376c08, 0x5141ab53, 0x2748774c, 0xdf8eeb99, 0x34b0bcb5, 0xe19b48a8,
  0x391c0cb3, 0xc5c95a63, 0x4ed8aa4a, 0xe3418acb, 0x5b9cca4f, 0x7763e373, 0x682e6ff3, 0xd6b2b8a3,
  0x748f82ee, 0x5defb2fc, 0x78a5636f, 0x43172f60, 0x84c87814, 0xa1f0ab72, 0x8cc70208, 0x1a6439ec,
  0x90befffa, 0x23631e28, 0xa4506ceb, 0xde82bde9, 0xbef9a3f7, 0xb2c67915, 0xc67178f2, 0xe372532b,
  0xca273ece, 0xea26619c, 0xd186b8c7, 0x21c0c207, 0xeada7dd6, 0xcde0eb1e, 0xf57d4f7f, 0xee6ed178,
  0x06f067aa, 0x72176fba, 0x0a637dc5, 0xa2c898a6, 0x113f9804, 0xbef90dae, 0x1b710b35, 0x131c471b,
  0x28db77f5, 0x23047d84, 0x32caab7b, 0x40c72493, 0x3c9ebe0a, 0x15c9bebc, 0x431d67c4, 0x9c100d4c,
  0x4cc5d4be, 0xcb3e42b6, 0x597f299c, 0xfc657e2a, 0x5fcb6fab, 0x3ad6faec, 0x6c44198c, 0x4a475817,
];
