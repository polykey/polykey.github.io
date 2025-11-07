import { describe, it } from "node:test";
import { sha512 } from "./sha512.mjs";
import assert from "node:assert";

const testVectors = [
  new Uint8Array([]),
  new Uint8Array([0x61, 0x62, 0x63]),
  new Uint8Array([
    0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70,
    0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a,
  ]),
  new Uint8Array(64).fill(0x61),
  new Uint8Array(65).fill(0x62),
];
describe("sha512", () => {
  for (const vec of testVectors) {
    it(`should hash ${vec.length} bytes`, async () => {
      const hashLib = new Uint8Array(await crypto.subtle.digest("SHA-512", vec.buffer));
      const hashMy = new Uint8Array(sha512(vec.buffer));
      assert.deepStrictEqual(hashMy, hashLib);
    });
  }
});
