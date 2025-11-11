import test from "node:test";
import {
  B,
  L,
  ge_frombytes,
  ge_tobytes,
  is_zero,
  point_add,
  point_power,
  to_point2,
} from "./ed25519.mjs";
import assert from "node:assert";
import {
  array_to_bigint_LE,
  array_to_hex,
  hex_to_array,
} from "../utils/bytes.mjs";
import * as fs from "fs";
import { ZERO_POINT, ZERO_SCALAR } from "./utils.mjs";

test("B", () => {
  assert.ok(!is_zero(B));

  assert.strictEqual(
    array_to_hex(ge_tobytes(point_power(B, 2n))),
    "c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd6022"
  );

  assert.strictEqual(
    array_to_hex(ge_tobytes(point_power(B, 5n))),
    "edc876d6831fd2105d0b4389ca2e283166469289146e2ce06faefe98b22548df"
  );

  assert.strictEqual(
    array_to_hex(
      ge_tobytes(
        point_power(
          B,
          array_to_bigint_LE(
            hex_to_array(
              "12581e70a192aeb9ac1411b36d11fc06393db55998190491c063807a6b4d730d"
            )
          )
        )
      )
    ),
    "14e35209936de59710e4a3a55b1887a6f3a390c0b1b2d132a0158ff3b60581e0"
  );

  assert.ok(is_zero(point_power(B, L)));
});

/** @param {string} encoded  */
function check_ge_frombytes(encoded) {
  test(`${encoded}`, () => {
    assert.strictEqual(
      array_to_hex(ge_tobytes(ge_frombytes(hex_to_array(encoded)))),

      encoded
    );
  });
}

check_ge_frombytes(
  "edc876d6831fd2105d0b4389ca2e283166469289146e2ce06faefe98b22548df"
);

for (const encodedPoint of fs
  .readFileSync(new URL("./ed25519.ge_frombytes.testdata.txt", import.meta.url))
  .toString()
  .split("\n")
  .map((x) => x.trim())
  .filter((x) => x)) {
  check_ge_frombytes(encodedPoint);
}

test("Subgroup 1", () => {
  const buf = ge_tobytes([
    0x0000000000000000000000000000000000000000000000000000000000000001n,
    0x0000000000000000000000000000000000000000000000000000000000000000n,
  ]);
  const point = ge_frombytes(buf);
  if (is_zero(point)) {
    throw new Error("Point is zero");
  }

  const mul8 = point_power(point, 8n);
  if (!is_zero(mul8)) {
    throw new Error("Point * 8 is not zero");
  }
});

test("Subgroup 2", () => {
  // Not from the main subgroup
  const buf1 = ge_tobytes([
    0x0000000000000000000000000000000000000000000000000000000000000001n,
    0x0000000000000000000000000000000000000000000000000000000000000000n,
  ]);
  const point1 = ge_frombytes(buf1);
  assert.strictEqual(is_zero(point1), false, "Point1 is not zero");
  assert.strictEqual(
    is_zero(point_power(point1, 8n)),
    true,
    "Point1 * 8 is zero"
  );

  assert.strictEqual(
    is_zero(point_power(point1, L)),
    false,
    "Point1 * L is not zero (order is not L)"
  );

  const point2 = ge_frombytes(
    hex_to_array(
      "edc876d6831fd2105d0b4389ca2e283166469289146e2ce06faefe98b22548df"
    )
  );
  assert.strictEqual(is_zero(point2), false, "Point2 is not zero");
  assert.strictEqual(
    is_zero(point_power(point2, 8n)),
    false,
    "Point2 * 8 is not zero"
  );
  assert.strictEqual(
    is_zero(point_power(point2, L)),
    true,
    "Point2 * L is zero (order is L)"
  );

  const point3 = point_add(point1, point2);
  assert.strictEqual(is_zero(point3), false, "Point3 is not zero");
  assert.strictEqual(
    is_zero(point_power(point3, 8n)),
    false,
    "Point3 * 8 is not zero"
  );

  assert.strictEqual(
    is_zero(point_power(point3, L)),
    false,
    "Point3 * L is not zero (order is not L)"
  );
});

test("zero point", () => {
  assert.strictEqual(is_zero(ge_frombytes(ZERO_POINT)), true);
});

test("zero point", () => {
  assert.deepStrictEqual(ZERO_POINT, new Uint8Array([1, ...Array(31).fill(0)]));
});

test("zero scalar", () => {
  assert.deepStrictEqual(ZERO_SCALAR, new Uint8Array([...Array(32).fill(0)]));
});

test("zero scalar point", () => {
  const point = ge_frombytes(ZERO_SCALAR);
  assert.strictEqual(is_zero(point), false);
  const pointL = point_power(point, L);
  assert.strictEqual(is_zero(pointL), false);
});
