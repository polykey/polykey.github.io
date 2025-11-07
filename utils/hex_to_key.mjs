import { hex_to_array } from "./bytes.mjs";

/**
 *
 * @param {string|Uint8Array<ArrayBuffer>} s
 * @returns {import("../lib-ed25519/ed25519.types.js").Key}
 */
export function hex_to_key(s) {
  if (!s) {
    throw new Error(`No value`);
  }
  if (typeof s === "object" && s instanceof Uint8Array) {
    return s;
  }
  const k = hex_to_array(s);
  if (k.length !== 32) {
    throw new Error("Wrong length");
  }
  return k;
}
