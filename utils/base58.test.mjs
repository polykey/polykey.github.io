import { describe, test } from "node:test";
import * as assert from "node:assert";

import { base58decode, base58encode } from "./base58.mjs";

const data1 = new Uint8Array([
  0x11, 0x61, 0x43, 0xe5, 0xe5, 0x39, 0x8e, 0x8e, 0x76, 0xd1, 0x1d, 0xd1, 0x9c, 0x56, 0xf6, 0xbf,
  0x14, 0x79, 0xb6, 0x49, 0xfa, 0xc5, 0x6c, 0xae, 0x7a, 0x38, 0xc7, 0xb1, 0x72, 0x93, 0x45, 0xb,
  0x1e, 0x7e, 0x3, 0x57, 0x2f, 0xca, 0x2a, 0x9b, 0x7f, 0xcf, 0x95, 0xe6, 0x19, 0x48, 0x2b, 0x9c,
  0xbb, 0x70, 0x13, 0xe7, 0xf3, 0x9e, 0x88, 0xe7, 0x8d, 0xef, 0x5d, 0x71, 0xb6, 0x28, 0x40, 0x91,
  0x41, 0xc, 0xbd, 0x28, 0x4b, 0x6d, 0x6f, 0x4, 0x3c, 0xef, 0xd0, 0x1, 0x83, 0x1e, 0xe8, 0x67, 0x55,
  0x7e, 0xee, 0xfb, 0xc, 0xaa, 0x8a, 0xdb, 0x30, 0xbc, 0x13, 0x11, 0xee, 0xe9, 0x34, 0x1, 0x4f,
  0x7d, 0x5e, 0x16, 0x82, 0x5, 0x72, 0xb3, 0x59, 0xf2, 0x91, 0xdd, 0x65, 0x93, 0x9c, 0x89, 0x26,
  0x12, 0x91, 0x7f, 0xe2, 0x70, 0x83, 0xdc, 0x9a, 0x24, 0x3, 0x83, 0x96, 0x22, 0x12, 0xf,
]);

const encoded1 =
  "3ucDfCTGmJmLsfzvPYzJv24RdyCP9WP1FMShs3pVoMia66p9dN4Dj7gNNvgt6sw4FMYMP8L" +
  "MyCgBpQjwxLiNKa56Bt4isDVhWo5BCATG8q5QiaFJRAjbBehMC99nfWA9hKNQEJ9h23GyJr6G3c2ANv7zBa7NMNdhn4LG3SnMkC8x9S22";

const data2 = new Uint8Array([
  0x12, 0xf4, 0xb5, 0x31, 0xe1, 0xa5, 0xc8, 0x83, 0xf2, 0xba, 0xb8, 0xfc, 0xfc, 0x54, 0x21, 0x17,
  0x7d, 0x5e, 0xc5, 0x4c, 0xa8, 0x5f, 0xd4, 0xef, 0x79, 0x25, 0x40, 0x14, 0xc4, 0xb9, 0x6c, 0x58,
  0x81, 0x46, 0x32, 0xf2, 0x47, 0x67, 0xf4, 0xfd, 0xcf, 0x32, 0xab, 0xae, 0x9e, 0x15, 0xd0, 0x18,
  0xb9, 0xe3, 0xc4, 0xf7, 0xeb, 0x37, 0x1c, 0xc6, 0x2a, 0x24, 0xc1, 0x6f, 0x21, 0xae, 0x5e, 0xf2,
  0x20, 0x7d, 0xf0, 0x52, 0x76,
]);
const encoded2 =
  "4AtxjDf49vAhbnBs7pKRMpMyFPABJbF1QMGGGNgrVRG3Nd84oWHq6Rzbf5cQBqWbdZY6N4jojyYwF83r3D4QLkos4fcijeM";

const data3 = new Uint8Array([
  1, 0, 0, 0, 239, 129, 215, 8, 47, 86, 194, 35, 82, 39, 14, 63, 4, 109, 78, 41, 159, 83, 224, 24,
  206, 148, 97, 151, 255, 187, 86, 233, 118, 103, 59, 38, 222, 155, 53, 72, 212, 84, 142, 255, 132,
  183, 165, 156, 57, 13, 29, 225, 42, 215, 137, 186, 237, 122, 182, 145, 22, 169, 143, 125, 163,
  126, 113, 180, 71, 183, 190, 20, 9, 38, 100, 19, 251, 23, 133, 167, 168, 141, 216, 205, 121, 46,
  74, 178, 150, 1, 44, 75, 79, 202, 173, 217, 135, 141, 81, 10, 254, 59, 149, 62, 14, 120, 15, 127,
  4, 220, 203, 204, 212, 216, 122, 108, 63, 139, 228, 128, 103, 130, 244, 187, 62, 13, 226, 0, 67,
  47, 159, 9,
]);

const encoded3 =
  "1Ahg1uwaG798vFJewaey9x1jwwMcV4vejbZ5haqAni6kLofGbLe66C" +
  "XcWsTXMbGStKAYUAvKNDUWmgir8qSdTUQCUM6ZSHFFQsu2XmSDpiw3iv" +
  "VCBn46HhpoBS6EUdGmP7z8Pg2QzQCaKHX3RNJaJovPmucbsQhym5ikXJKC7mhMVtvs2icAcp";

const data4 = new Uint8Array([
  2, 2, 19, 89, 184, 153, 17, 170, 175, 154, 27, 73, 144, 0, 57, 72, 31, 31, 130, 89, 150, 38, 145,
  205, 83, 48, 102, 203, 223, 119, 163, 198, 248, 183, 131, 168, 18, 231, 255, 242, 246, 231, 244,
  79, 30, 151, 148, 62, 135, 54, 108, 178, 123, 95, 181, 133, 123, 198, 34, 241, 139, 54, 61, 104,
  60, 35, 222, 249, 26, 159, 2, 11, 165, 29, 78, 136, 187, 188, 161, 1, 126, 138, 146, 13, 22, 122,
  177, 63, 246, 101, 57, 184, 155, 197, 171, 118, 14, 101, 0, 38, 146, 161, 205, 31, 18, 221, 231,
  105, 6, 245, 250, 248, 162, 177, 14, 184, 254, 141, 164, 189, 185, 145, 250, 172, 127, 137, 146,
  134, 136, 7, 52, 137, 13, 28, 66, 85, 251, 240, 252, 13, 172, 68, 210, 189, 218, 173, 0, 7, 76,
  10, 10, 100, 33, 49, 171, 122, 96, 129, 102, 193, 148, 3,
]);
const encoded4 =
  "1LUudF16QT3WNZS2REvi3y6Cw7Ep4tB3iEv3DQmnhYzqibsAx1Sz6LyiJJJ5qPRQnqPcjRxQ965" +
  "3SMhmEFsCNWTyB4SCgsYXXCvUcpQLgK1CfSNAcKo7PhdFciDLxhbowPFb3QeQoZKw9wt4A2qgYA" +
  "UoRhUDK8e3YQm9vY3GJ5aFukBPPkeKRDa9jf2j99WLNvuJ7ndaRtBNFuLtB6Z2NPy2vd2YCGJ";

describe("base58", () => {
  test("base58encode 1", () => {
    const enc = base58encode(data1);
    assert.strictEqual(enc, encoded1);
  });
  test("base58encode 2", () => {
    const enc = base58encode(data2);
    assert.strictEqual(enc, encoded2);
  });
  test("base58encode 3", () => {
    const enc = base58encode(data3);
    assert.strictEqual(enc, encoded3);
  });
  test("base58encode 4", () => {
    const enc = base58encode(data4);
    assert.strictEqual(enc, encoded4);
  });
  test("base58encode 1,0,0,0", () => {
    const enc = base58encode(new Uint8Array([1, 0, 0, 0]));
    assert.strictEqual(enc, "12UzHM");
  });

  test("base58decode 1", () => {
    const dec = base58decode(encoded1);
    assert.deepStrictEqual(dec, data1);
  });
  test("base58decode 2", () => {
    const dec = base58decode(encoded2);
    assert.deepStrictEqual(dec, data2);
  });
  test("base58decode 3", () => {
    const dec = base58decode(encoded3);
    assert.deepStrictEqual(dec, data3);
  });
  test("base58decode 4", () => {
    const dec = base58decode(encoded4);
    assert.deepStrictEqual(dec, data4);
  });
  test("base58decode 1,0,0,0", () => {
    const dec = base58decode("12UzHM");
    assert.deepStrictEqual(dec, new Uint8Array([1, 0, 0, 0]));
  });
});
