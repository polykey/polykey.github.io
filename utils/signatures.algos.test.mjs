import { describe, it } from "node:test";
import { array_to_hex, hex_to_array, joinBuffers } from "./bytes.mjs";
import { sha256 } from "../lib-hashes/sha256.mjs";
import { privKeyToPubKey } from "../lib-multisig/utils.mjs";
import { sha512 } from "../lib-hashes/sha512.mjs";
import assert from "node:assert";
import {
  makeEd25519Signature,
  verifyEdDSASignature,
} from "./signatures.algos.mjs";
import { getSecretKeysFromEd25519Secret } from "../lib-ed25519/utils.mjs";

describe("verifyEdDSASignature", () => {
  it("pgp test vector", () => {
    // https://www.rfc-editor.org/rfc/rfc9580.html#appendix-A.1
    const secret = hex_to_array(
      "1a8b1ff05ded48e18bf50166c664ab023ea70003d78d9e41f5758a91d850f8d2"
    );
    const [secretKey] = getSecretKeysFromEd25519Secret(secret);

    const pubKey = privKeyToPubKey(secretKey);
    console.info(`Public key: ${array_to_hex(pubKey)}`);

    assert.deepStrictEqual(
      pubKey,
      hex_to_array(
        "3f098994bdd916ed4053197934e4a87c80733a1280d62f8010992e43ee3b2406"
      )
    );

    const m = hex_to_array(
      "4f70656e504750040016080006050255f95f9504ff0000000c"
    );
    const mHash = new Uint8Array(sha256(m.buffer));
    // hash is f6220a3f757814f4c2176ffbb68b00249cd4ccdc059c4b34ad871f30b1740280
    const r = hex_to_array(
      "56f90cca98e2102637bd983fdb16c131dfd27ed82bf4dde5606e0d756aed3366"
    );
    const s = hex_to_array(
      "d09c4fa11527f038e0f57f2201d82f2ea2c9033265fa6ceb489e854bae61b404"
    );

    const ok = verifyEdDSASignature(pubKey, joinBuffers(r, s), mHash);
    assert.strictEqual(ok, true);
  });

  it("Invalid signature", () => {
    const pubkey = hex_to_array(
      "3f098994bdd916ed4053197934e4a87c80733a1280d62f8010992e43ee3b2406"
    );
    const message = hex_to_array(
      "4f70656e504750040016080006050255f95f9504ff0000000c"
    ); // Not hashed
    const signature = hex_to_array(
      "56f90cca98e2102637bd983fdb16c131dfd27ed82bf4dde5606e0d756aed3366" +
        "d09c4fa11527f038e0f57f2201d82f2ea2c9033265fa6ceb489e854bae61b404"
    );
    const ok = verifyEdDSASignature(pubkey, signature, message);
    assert.strictEqual(ok, false);
  });

  it("Signing", () => {
    const secretKey = hex_to_array(
      "4c3a1d213fbdfb14c3bf4d2a2f1b8f11f8e5377b64f5e5f1d6f1c6d9c8b8b7a0"
    );
    const pubkey = privKeyToPubKey(secretKey);
    const message = new Uint8Array([1, 2, 3, 4, 5]);

    const nonceSecret = hex_to_array(
      "f4c3b00c5f3d8e2a1b2c3d4e5f60718273645566778899aabbccddeeff001122"
    );

    const signature = makeEd25519Signature(secretKey, nonceSecret, message);
    const ok = verifyEdDSASignature(new Uint8Array(pubkey), signature, message);
    assert.strictEqual(ok, true);
  });
});
