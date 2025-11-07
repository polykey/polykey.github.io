import { keccak256_arrays } from "../lib-hashes/keccak.hash_arrays.mjs";
import { multisig_setup_rounds_required } from "./MultisigWallet.funcs.mjs";
import { MultisigWallet } from "./MultisigWallet.mjs";

/**
 *
 * @param {number} n
 * @param {number} threshold
 */
export function makeWallets(n, threshold) {
  // console.info(`Making ${n}-of-${threshold} multisig wallets`);
  const privKeys = Array.from({ length: n }, (_, i) => {
    const buf = new Uint8Array(32).fill(0x10);
    new Uint32Array(buf.buffer)[1] = i;
    return buf;
  });

  const wallets = privKeys.map(
    (k, i) =>
      new MultisigWallet({
        privSpendKey: k,
        privViewKey: keccak256_arrays([k]),
        name: `W${i + 1}`,
        r_secret_base: keccak256_arrays([k, new Uint8Array([0x42])]),
      })
  );

  const init_msgs = wallets.map((w) => w.prepare_multisig());

  let nextRoundMsg = wallets.map((w) => w.make_multisig(threshold, init_msgs));

  {
    const walletsNew = wallets.map((w) => new MultisigWallet(w.export()));
    wallets.length = 0;
    wallets.push(...walletsNew);
  }

  const expected_rounds = multisig_setup_rounds_required(n, threshold);
  let kex_round = 1;

  while (true) {
    const is_ready = unique(
      wallets.map((w) => w.get_multisig_status().is_ready)
    );
    const threshold = unique(
      wallets.map((w) => w.get_multisig_status().threshold)
    );
    const total = unique(wallets.map((w) => w.get_multisig_status().total));
    const kex_is_done = unique(
      wallets.map((w) => w.get_multisig_status().kex_is_done)
    );

    if (is_ready) {
      break;
    }
    nextRoundMsg = wallets.map((w) => w.exchange_multisig_keys(nextRoundMsg));
    kex_round++;

    {
      const walletsNew = wallets.map((w) => new MultisigWallet(w.export()));
      wallets.length = 0;
      wallets.push(...walletsNew);
    }

    if (kex_round > expected_rounds) {
      throw new Error(
        `Exceeded expected number of key exchange rounds: ${expected_rounds} != ${kex_round}`
      );
    }
  }

  if (kex_round !== expected_rounds) {
    throw new Error(
      `Exceeded expected number of key exchange rounds: ${expected_rounds} != ${
        kex_round - 1
      }`
    );
  }

  const addr = unique(nextRoundMsg);

  /// console.info(`Done in ${kex_round} exchange rounds. Adress = ${addr}`);

  return { addr, wallets, privKeys };
}

/**
 * @template T
 * @param {T[]} arr
 * @returns {T}
 */
export function unique(arr) {
  if (arr.length === 0) {
    throw new Error("Empty array");
  }
  const first = arr[0];
  for (let i = 1; i < arr.length; i++) {
    if (arr[i] !== first) {
      throw new Error("Not all elements are equal");
    }
  }
  return first;
}
