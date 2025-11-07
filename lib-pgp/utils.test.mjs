import { describe, it } from "node:test";
import assert from "node:assert";
import { readMpi, encodeMpi, packArmored, parseArmored } from "./utils.mjs";

describe("PGP tools", () => {
  describe("MPI decoding", () => {
    it("[0x00,0x00]", () =>
      assert.deepStrictEqual(readMpi(new Uint8Array([0x00, 0x00])), [0n, new Uint8Array([])]));
    it("[0x00,0x08,0xFF]", () =>
      assert.deepStrictEqual(readMpi(new Uint8Array([0x00, 0x08, 0xff])), [
        255n,
        new Uint8Array([]),
      ]));
    it("[0x00,0x09,0x01,0xFF]", () =>
      assert.deepStrictEqual(readMpi(new Uint8Array([0x00, 0x09, 0x01, 0xff])), [
        511n,
        new Uint8Array([]),
      ]));

    it.only("[0x00,0x02,0x01]", () =>
      assert.throws(() => readMpi(new Uint8Array([0x00, 0x02, 0x01]))));

    it.only("[0x00,0x08,0x01]", () =>
      assert.throws(() => readMpi(new Uint8Array([0x00, 0x08, 0x01]))));
  });

  describe("MPI encoding", () => {
    it("0n", () => assert.deepStrictEqual(encodeMpi(0n), new Uint8Array([0x00, 0x00])));
    it("255n", () => assert.deepStrictEqual(encodeMpi(255n), new Uint8Array([0x00, 0x08, 0xff])));
    it("511n", () =>
      assert.deepStrictEqual(encodeMpi(511n), new Uint8Array([0x00, 0x09, 0x01, 0xff])));
  });

  describe("Armor packing/unpacking", () => {
    it("should pack and unpack armored data", () => {
      const someData = new Uint8Array([0x01, 0x02, 0x03, 0x04, 0x05]);
      const armored = packArmored("PUBLIC KEY BLOCK", someData, {
        Comment: "Test comment",
      });
      const unpacked = parseArmored(armored);
      assert.deepStrictEqual(unpacked.data, someData);
      assert.deepStrictEqual(unpacked.headers, { Comment: "Test comment" });
      assert.strictEqual(unpacked.type, "PUBLIC KEY BLOCK");
      assert.strictEqual(unpacked.isCrcOk, true);
    });
  });
});
