import { describe, it } from "node:test";
import { privKeyToPubKey } from "../lib-multisig/utils.mjs";
import assert from "node:assert";
import { signObject, verifySignedObject } from "./ed25519json.mjs";
import { hex_to_array } from "./bytes.mjs";

describe("Json signatures", () => {
  const secretKey = hex_to_array(
    "4c3a1d213fbdfb14c3bf4d2a2f1b8f11f8e5377b64f5e5f1d6f1c6d9c8b8b7a0"
  );
  const pubkey = privKeyToPubKey(secretKey);

  const nonceSecret = hex_to_array(
    "f4c3b00c5f3d8e2a1b2c3d4e5f60718273645566778899aabbccddeeff001122"
  );

  for (const message of [{}, { a: 1, b: "test" }, { data: [1, 2, 3, 4, 5] }]) {
    it(`should sign and verify message: ${JSON.stringify(message)}`, () => {
      const signature = signObject(message, secretKey, nonceSecret);
      const extractedMessage = verifySignedObject(signature);
      assert.deepStrictEqual(
        extractedMessage,
        message,
        "Extracted message should match original"
      );
    });
  }
});
