import { describe, it } from "node:test";
import { B, ge_tobytes } from "./ed25519.mjs";
import {
  ed25519pointToX25519point,
  x25519pointToEd25519point,
  x25519sharedSecret,
} from "./x25519.mjs";
import { array_to_hex, hex_to_array } from "../utils/bytes.mjs";
import assert from "node:assert";
import { addKeys, ZERO_POINT } from "./utils.mjs";

describe("X25519", () => {
  it(`should convert base Ed25519 point to X25519 point`, () => {
    const edPoint = new Uint8Array(ge_tobytes(B));
    const xPoint = ed25519pointToX25519point(edPoint);

    assert.strictEqual(
      array_to_hex(xPoint),
      "0900000000000000000000000000000000000000000000000000000000000000"
    );
  });

  it("x25519pointToEd25519point", () => {
    const xPoint = hex_to_array(
      "0900000000000000000000000000000000000000000000000000000000000000"
    );
    const edPoint0 = x25519pointToEd25519point(xPoint, 0);
    const edPoint1 = x25519pointToEd25519point(xPoint, 1);

    assert.notStrictEqual(array_to_hex(edPoint0), array_to_hex(edPoint1));

    assert.strictEqual(array_to_hex(edPoint0), array_to_hex(ge_tobytes(B)));

    const sum = addKeys(edPoint0, edPoint1);
    assert.strictEqual(array_to_hex(sum), array_to_hex(ZERO_POINT));
  });

  it("Test vector 1 from rfc", () => {
    const scalar = hex_to_array(
      "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"
    );
    const inputUcoord = hex_to_array(
      "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"
    );

    const sharedSecret = x25519sharedSecret(scalar, inputUcoord);

    const expectedUcoord = hex_to_array(
      "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    );

    assert.deepStrictEqual(sharedSecret, expectedUcoord);
  });
});
