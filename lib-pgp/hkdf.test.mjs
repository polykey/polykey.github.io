import { describe, it } from "node:test";
import assert from "node:assert";
import { hkdf } from "./hkdf.mjs";
import { hex_to_array } from "../utils/bytes.mjs";

describe("hkdf", () => {
  it("rfc test vector", () => {
    const ikm = hex_to_array("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    const salt = hex_to_array("000102030405060708090a0b0c");
    const info = hex_to_array("f0f1f2f3f4f5f6f7f8f9");
    const length = 42;

    const expectedPrk = hex_to_array(
      "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    );
    assert.strictEqual(expectedPrk.length, 32);
    const expectedOkm = hex_to_array(
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );
    assert.strictEqual(expectedOkm.length, length);

    const okm = hkdf(ikm, salt, info, "SHA256", length);
    assert.deepStrictEqual(okm, expectedOkm);
  });
});
