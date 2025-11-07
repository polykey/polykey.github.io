import { Keccak } from "./keccak.mjs";

/** @param {Uint8Array<ArrayBuffer>[]} toHash */
export function keccak256_arrays(toHash) {
  const hash = new Keccak("keccak256");
  for (const hashItem of toHash) {
    hash.update(hashItem);
  }
  return hash.digest();
}
