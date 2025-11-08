import { config } from "./config.mjs";

/**
 *
 * @param {string} name
 * @param {number} created_at
 * @returns {import("../lib-ed25519/ed25519.types.js").Key}
 */
export function walletNameToPrivViewKey(name, created_at) {
  const privViewKey = new Uint8Array(32).fill(0);

  const encoder = new TextEncoder();
  const uint8 = encoder.encode(name);
  if (uint8.length > 32 - 1 - (config.useZeroStartDate ? 0 : 2)) {
    throw new Error("Name too long");
  }
  privViewKey.set(uint8);

  if (!config.useZeroStartDate) {
    privViewKey[30] = (created_at >> (8 + 16)) & 0xff;
    privViewKey[31] = (created_at >> 16) & 0xff;
  }
  return privViewKey;
}

/**
 *
 * @param {import("../lib-ed25519/ed25519.types.js").Key} privViewKey
 * @returns
 */
export function privViewKeyToWalletName(privViewKey) {
  const decoder = new TextDecoder();
  const zeroIndex = privViewKey.indexOf(0);

  const sliceEnd =
    zeroIndex === -1 || zeroIndex > 31 - (config.useZeroStartDate ? 0 : 2)
      ? privViewKey.length - 1 - (config.useZeroStartDate ? 0 : 2)
      : zeroIndex;
  const name = decoder.decode(privViewKey.slice(0, sliceEnd));

  const created_at = config.useZeroStartDate
    ? 0
    : ((privViewKey[30] << 8) + privViewKey[31]) * 0x10000;

  return { name, created_at };
}
