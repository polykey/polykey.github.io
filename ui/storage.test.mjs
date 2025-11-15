import test, { describe } from "node:test";
import * as assert from "node:assert";
import { MultisigWallet } from "../lib-multisig/MultisigWallet.mjs";
import { walletNameToPrivViewKey } from "./utils.mjs";
import {
  decryptWallet,
  encryptWalletAndAddMeta,
  loadWalletsFromLocalStorage,
  saveWalletToLocalStorage,
} from "./storage.mjs";

/**
 * @type {Record<string, string|any>}
 */
const storage = {
  getItem: (/** @type {string} */ key) => storage[key] || null,
  setItem: (/** @type {string} */ key, /** @type {string} */ value) => {
    storage[key] = value;
  },
  removeItem: (/** @type {string} */ key) => {
    delete storage[key];
  },
};
/** @type {any} */ (globalThis).localStorage = storage;
describe("Storage module", () => {
  for (const password of ["", "some_password"]) {
    test(`Password=${password || "<empty>"}`, async () => {
      const wallet = new MultisigWallet({
        name: "Test Wallet",
        privSpendKey: walletNameToPrivViewKey("Spend", 1),
        privViewKey: walletNameToPrivViewKey("Test Wallet", 1),
        r_secret_base: walletNameToPrivViewKey("Nonce", 1),
      });

      const encryptedWithMeta = await encryptWalletAndAddMeta(
        wallet,
        new Date().toISOString(),
        password,
        false
      );

      await saveWalletToLocalStorage(encryptedWithMeta);

      const metas = loadWalletsFromLocalStorage();
      assert.strictEqual(metas.length, 1);
      const meta = metas[0];
      assert.strictEqual(meta.name, "Test Wallet");

      const loaded = await decryptWallet(meta, password);
      assert.strictEqual(loaded.name, wallet.name);
      assert.deepStrictEqual(loaded.privSpendKey, wallet.privSpendKey);
      assert.deepStrictEqual(loaded.privViewKey, wallet.privViewKey);
    });
  }
});
