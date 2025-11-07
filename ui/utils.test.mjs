import test, { describe, it } from "node:test";
import * as assert from "node:assert";
import { privViewKeyToWalletName, walletNameToPrivViewKey } from "./utils.mjs";

describe("Wallet name encoding", () => {
  it("small name", () => {
    const name = "Test Wallet";
    const created_at = Math.floor(new Date().getTime() / 1000);

    const privViewKey = walletNameToPrivViewKey(name, created_at);
    const result = privViewKeyToWalletName(privViewKey);
    assert.strictEqual(result.name, name);
    assert.strictEqual(result.created_at, created_at & ~0xffff);
  });

  it("long name", () => {
    const name = "Test WalletabcdefghijklmnopqrstuANSDOWORNTMSAX".slice(0, 29);
    const created_at = Math.floor(new Date().getTime() / 1000);

    const privViewKey = walletNameToPrivViewKey(name, created_at);
    const result = privViewKeyToWalletName(privViewKey);
    assert.strictEqual(result.name, name);
    assert.strictEqual(result.created_at, created_at & ~0xffff);
  });
});
