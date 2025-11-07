import * as assert from "node:assert";
import { describe, test } from "node:test";
import {
  check_signature,
  decodeAddress,
  encodeAddress,
  generate_signature,
  generate_signature_with_k,
  privKeyToPubKey,
  read_varint,
  signWithAddress,
  verifyWithAddress,
  write_varint,
} from "./utils.mjs";
import { binomial_coefficient } from "./utils.mjs";
import { hex_to_key } from "../utils/hex_to_key.mjs";

const secretKey = new Uint8Array([
  0xcd, 0x5a, 0x28, 0x98, 0x85, 0xaa, 0x83, 0xa6, 0xb8, 0xf9, 0x9f, 0x7a, 0x4e,
  0xfd, 0x5b, 0x91, 0xa1, 0x14, 0xc2, 0x2a, 0x7e, 0x49, 0xab, 0x0, 0x9d, 0xd9,
  0xe3, 0xf4, 0x55, 0x8c, 0x61, 0xb,
]);

const publicKey = new Uint8Array([
  0x1e, 0x7e, 0x3, 0x57, 0x2f, 0xca, 0x2a, 0x9b, 0x7f, 0xcf, 0x95, 0xe6, 0x19,
  0x48, 0x2b, 0x9c, 0xbb, 0x70, 0x13, 0xe7, 0xf3, 0x9e, 0x88, 0xe7, 0x8d, 0xef,
  0x5d, 0x71, 0xb6, 0x28, 0x40, 0x91,
]);

const data_hash = new Uint8Array([
  0x76, 0xd6, 0xee, 0x9b, 0x50, 0xa8, 0x9b, 0xd5, 0xfb, 0x7a, 0xc6, 0x16, 0x9d,
  0x9c, 0x19, 0x6, 0x20, 0x26, 0x70, 0x3, 0x4b, 0x13, 0x1e, 0x7a, 0x26, 0xa2,
  0xc3, 0x1e, 0xff, 0x84, 0xd3, 0x48,
]);

describe("utils", () => {
  describe("privKeyToPubKey", () => {
    test("pubkey", () => {
      const pub = privKeyToPubKey(secretKey);
      assert.deepEqual(pub, publicKey);
    });
  });

  describe("generate_signature_with_k", () => {
    test("sig1", () => {
      // -exec p/x prefix_hash

      const k = new Uint8Array([
        0x2d, 0x5c, 0xab, 0x3a, 0x40, 0x7, 0xe9, 0xf2, 0x31, 0xc1, 0xf2, 0x6c,
        0xdc, 0x15, 0x71, 0xf, 0xe1, 0x29, 0xe2, 0x33, 0xbd, 0x66, 0x26, 0xb4,
        0xa, 0x2a, 0x83, 0x7e, 0x3b, 0x7b, 0xd9, 0x3,
      ]);

      /*
      const bufCom = new Uint8Array([
        0x3a, 0xaf, 0x78, 0x58, 0x41, 0xd8, 0xb5, 0x22, 0xb3, 0x24, 0x20, 0x52, 0x3c, 0xd9, 0x4,
        0x10, 0x3b, 0xc7, 0x80, 0xb8, 0x1f, 0x29, 0x1, 0x6f, 0x2b, 0x6b, 0xe0, 0x3c, 0xed, 0xf3,
        0x26, 0xec,
      ]);
      */

      const sig_c = new Uint8Array([
        0xa7, 0x44, 0x44, 0xaf, 0xf1, 0x5b, 0xf8, 0x7c, 0xf4, 0xab, 0x76, 0x17,
        0x3d, 0x2b, 0x88, 0x17, 0xe2, 0x42, 0x4b, 0x98, 0xe2, 0x5e, 0x62, 0x76,
        0x6d, 0xda, 0x2e, 0x52, 0xca, 0x8, 0xc7, 0x9,
      ]);

      const sig_r = new Uint8Array([
        0xac, 0x91, 0xe1, 0x48, 0xfc, 0x71, 0x38, 0x63, 0xae, 0x50, 0x1, 0x2f,
        0x66, 0xc4, 0xb1, 0xe, 0x1d, 0x65, 0xa3, 0x1a, 0xc4, 0xea, 0xc4, 0x93,
        0xfb, 0x51, 0x35, 0x6f, 0x5e, 0x9a, 0x70, 0x3,
      ]);

      const sig = generate_signature_with_k(data_hash, secretKey, k);
      assert.deepEqual(sig?.c, sig_c);
      assert.deepEqual(sig?.r, sig_r);
    });
  });

  test("check sig", () => {
    const sig = generate_signature(data_hash, secretKey);
    assert.strictEqual(check_signature(data_hash, publicKey, sig), true);
  });

  describe("binomial_coefficient", () => {
    test("5 choose 3", () => {
      assert.strictEqual(binomial_coefficient(5, 3), 10);
    });
    test("10 choose 3", () => {
      assert.strictEqual(binomial_coefficient(10, 3), 120);
    });
    test("16 choose 8", () => {
      assert.strictEqual(binomial_coefficient(16, 8), 12870);
    });
    test("0 choose 0", () => {
      assert.strictEqual(binomial_coefficient(0, 0), 1);
    });
    test("5 choose 0", () => {
      assert.strictEqual(binomial_coefficient(5, 0), 1);
    });
    test("5 choose 5", () => {
      assert.strictEqual(binomial_coefficient(5, 5), 1);
    });
    test("5 choose 6", () => {
      assert.throws(() => binomial_coefficient(5, 6));
    });
    test("3 choose 5", () => {
      assert.throws(() => binomial_coefficient(3, 5));
    });
  });

  describe("encodeAddress", () => {
    test("works", () => {
      const pubSpendKey = new Uint8Array([
        0x72, 0xdb, 0xf5, 0x4, 0x90, 0x89, 0x7c, 0x2c, 0x9e, 0x47, 0xb7, 0x5c,
        0xb4, 0x23, 0x6c, 0x83, 0xd2, 0xb, 0x67, 0x3a, 0x94, 0xb4, 0x78, 0xdc,
        0x59, 0x2b, 0x39, 0x5d, 0xf1, 0x75, 0x31, 0xf9,
      ]);
      const pubViewKey = new Uint8Array([
        0xe1, 0x47, 0x44, 0x24, 0x33, 0xc7, 0xab, 0x1f, 0xe0, 0xb5, 0xc4, 0xa1,
        0xbf, 0xa5, 0x1, 0x1b, 0xff, 0x42, 0x52, 0xe7, 0xb5, 0x8a, 0xe6, 0xe8,
        0x31, 0xa7, 0xb3, 0xfc, 0xde, 0x6, 0x22, 0x32,
      ]);
      const expectedAddress =
        "45yZZco1zpK8TrVFN2SjudP3pnQsRZF7ddreyMThwkXiio9e5A51vDY6LFkarzME5v5gcCwKRCkiRfqaCHaGt9gd6hHpnBK";
      const address = encodeAddress(pubSpendKey, pubViewKey);
      assert.strictEqual(address, expectedAddress);
    });
  });

  describe("decodeAddress", () => {
    test("works", () => {
      const pubSpendKey = new Uint8Array([
        0x72, 0xdb, 0xf5, 0x4, 0x90, 0x89, 0x7c, 0x2c, 0x9e, 0x47, 0xb7, 0x5c,
        0xb4, 0x23, 0x6c, 0x83, 0xd2, 0xb, 0x67, 0x3a, 0x94, 0xb4, 0x78, 0xdc,
        0x59, 0x2b, 0x39, 0x5d, 0xf1, 0x75, 0x31, 0xf9,
      ]);
      const pubViewKey = new Uint8Array([
        0xe1, 0x47, 0x44, 0x24, 0x33, 0xc7, 0xab, 0x1f, 0xe0, 0xb5, 0xc4, 0xa1,
        0xbf, 0xa5, 0x1, 0x1b, 0xff, 0x42, 0x52, 0xe7, 0xb5, 0x8a, 0xe6, 0xe8,
        0x31, 0xa7, 0xb3, 0xfc, 0xde, 0x6, 0x22, 0x32,
      ]);
      const address =
        "45yZZco1zpK8TrVFN2SjudP3pnQsRZF7ddreyMThwkXiio9e5A51vDY6LFkarzME5v5gcCwKRCkiRfqaCHaGt9gd6hHpnBK";
      const data = decodeAddress(address);
      assert.deepStrictEqual(data, {
        netbyte: 18,
        pubSpendKey,
        pubViewKey,
      });
    });
  });

  describe("Signing", () => {
    test("works", () => {
      const spendKey = hex_to_key("aa".repeat(32));
      const viewKey = hex_to_key("bb".repeat(32));
      const address = encodeAddress(
        privKeyToPubKey(spendKey),
        privKeyToPubKey(viewKey)
      );

      const data = new Uint8Array(1024).fill(0xaa);

      const sig1 = signWithAddress(
        data,
        privKeyToPubKey(spendKey),
        privKeyToPubKey(viewKey),
        0,
        spendKey
      );
      assert.strictEqual(verifyWithAddress(data, address, sig1), "spend");

      const sig2 = signWithAddress(
        data,
        privKeyToPubKey(spendKey),
        privKeyToPubKey(viewKey),
        1,
        viewKey
      );
      assert.strictEqual(verifyWithAddress(data, address, sig2), "view");

      const otherSpendKey = hex_to_key("cc".repeat(32));
      const sig3 = signWithAddress(
        data,
        privKeyToPubKey(otherSpendKey),
        privKeyToPubKey(viewKey),
        0,
        otherSpendKey
      );
      assert.strictEqual(verifyWithAddress(data, address, sig3), "none");
    });
  });

  describe("varints", () => {
    test("encode 0x3", () => {
      const encoded = write_varint(3);
      assert.deepStrictEqual(encoded, new Uint8Array([3]));
    });
    test("encode 0xff", () => {
      const encoded = write_varint(255);
      assert.deepStrictEqual(encoded, new Uint8Array([255, 1]));
    });
    test("encode 0xaabbccdd", () => {
      const encoded = write_varint(0xaabbccdd);
      assert.deepStrictEqual(encoded, new Uint8Array([221, 153, 239, 213, 10]));
    });

    for (const n of [0, 1, 127, 255, 0xaabb, 0xaabbccdd]) {
      test(`encode/decode 0x${n.toString(16)}`, () => {
        const encoded = write_varint(n);
        const [rest, decoded] = read_varint(encoded);
        assert.strictEqual(decoded, n);
        assert.strictEqual(rest.length, 0);
      });
    }
  });
});
