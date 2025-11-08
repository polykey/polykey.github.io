import test, { before, describe, it } from "node:test";
import * as assert from "node:assert";
import { privViewKeyToWalletName, walletNameToPrivViewKey } from "./utils.mjs";
import { config } from "./config.mjs";

describe("Wallet name encoding", () => {
  for (const useZeroStartDate of [true, false]) {
    describe(`useZeroStartDate=${useZeroStartDate}`, () => {
      before(() => {
        config.useZeroStartDate = useZeroStartDate;
      });
      it("small name", () => {
        const name = "Test Wallet";
        const created_at = useZeroStartDate
          ? 0
          : Math.floor(new Date().getTime() / 1000);

        const privViewKey = walletNameToPrivViewKey(name, created_at);
        const result = privViewKeyToWalletName(privViewKey);
        assert.strictEqual(result.name, name);
        assert.strictEqual(result.created_at, created_at & ~0xffff);
      });

      it("long name", () => {
        const name = "Test WalletabcdefghijklmnopqrstuANSDOWORNTMSAX".slice(
          0,
          config.useZeroStartDate ? 31 : 29
        );
        const created_at = useZeroStartDate
          ? 0
          : Math.floor(new Date().getTime() / 1000);

        const privViewKey = walletNameToPrivViewKey(name, created_at);
        const result = privViewKeyToWalletName(privViewKey);
        assert.strictEqual(result.name, name);
        assert.strictEqual(result.created_at, created_at & ~0xffff);
      });
      it("too long name", () => {
        const name = "Test WalletabcdefghijklmnopqrstuANSDOWORNTMSAX".slice(
          0,
          1 + (config.useZeroStartDate ? 31 : 29)
        );
        const created_at = Math.floor(new Date().getTime() / 1000);

        assert.throws(() => {
          walletNameToPrivViewKey(name, created_at);
        });
      });
    });
  }
});
