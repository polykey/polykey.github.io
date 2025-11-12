import { describe, it } from "node:test";
import { makeWallets } from "./testutils.mjs";
import { array_to_hex, hex_to_array } from "../utils/bytes.mjs";
import { combinations_count, privKeyToPubKey, sc_add } from "./utils.mjs";
import assert from "node:assert";
import { createPublicKey, verify } from "node:crypto";
import { exportEd25519PublicKey } from "../utils/ed25519.keys.mjs";
import {
  ed25519pointToX25519point,
  x25519secretToPublicKey,
  x25519sharedSecret,
} from "../lib-ed25519/x25519.mjs";

describe("Multisig wallet tests", () => {
  for (const [threshold, n] of [
    [2, 3],
    [1, 3],
    [3, 3],
    [3, 4],
    [4, 7],
    [3, 10],
  ]) {
    it(`should create ${threshold}-of-${n} multisig wallets and sign message`, async () => {
      const { addr, wallets, privKeys } = makeWallets(n, threshold);
      for (const w of wallets) {
        if (!w.get_multisig_status().is_ready) {
          throw new Error("Wallet is not ready");
        }
      }

      const pubkey = wallets[0].m_keys.m_account_address.m_spend_public_key;

      {
        const privKeysSet = new Set();
        for (const w of wallets) {
          for (const k of w._m_multisig_privkeys) {
            // console.info(`Wallet ${w.name} key piece: ${array_to_hex(k)}`);
            privKeysSet.add(array_to_hex(k));
          }
        }

        const piecesCount = combinations_count(n - threshold + 1, n);
        assert.strictEqual(
          privKeysSet.size,
          piecesCount,
          `Expecting ${piecesCount} unique key pieces`
        );

        const combinedPrivKey = Array.from(privKeysSet)
          .map((k) => hex_to_array(k))
          .reduce((acc, k) => {
            return sc_add(acc, k);
          }, new Uint8Array(32).fill(0));
        assert.deepStrictEqual(
          privKeyToPubKey(combinedPrivKey),
          pubkey,
          "Combined privkeys do not match public key"
        );

        if (false) {
          // TODO: Why private key are not clamped?
          for (const w of wallets) {
            for (const k of w._m_multisig_privkeys) {
              const pkHex = array_to_hex(k);
              console.info(
                `Wallet ${
                  w.name
                } has key piece: ${pkHex}, last byte in binary ${k[31]
                  .toString(2)
                  .padStart(8, "0")}`
              );
            }
          }
          console.info(
            `Final priv key : ${array_to_hex(
              combinedPrivKey
            )} and last byte in binary ${combinedPrivKey[31]
              .toString(2)
              .padStart(8, "0")}`
          );
        }
      }

      {
        const signingWallets = wallets.slice(0, threshold);

        const file = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);

        const noncesMsgs = await Promise.all(
          signingWallets.map((w) => w.signing.get_nonces_msg_for_message(file))
        );

        const partialSigs = await Promise.all(
          signingWallets.map((w) =>
            w.signing.get_partial_signature(file, noncesMsgs)
          )
        );

        const fileSha256Hash = new Uint8Array(
          await crypto.subtle.digest("SHA-256", file.buffer)
        );
        const signatures = await Promise.all(
          signingWallets.map((w) =>
            w.signing.combine_partial_signatures(fileSha256Hash, partialSigs)
          )
        );
        const signature = signatures[0];
        for (const sig of signatures) {
          assert.deepStrictEqual(
            sig,
            signature,
            "Combined signatures from different wallets do not match"
          );
        }

        {
          const pubPem = exportEd25519PublicKey(pubkey);
          const publicKey = createPublicKey(pubPem);
          const ok = verify(null, file, publicKey, signature);
          assert.strictEqual(ok, true, "Signature verification failed");
        }
      }

      {
        // Same as previous but using plural methods
        const signingWallets = wallets.slice(0, threshold);

        const file = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);

        const noncesMsgs = await Promise.all(
          signingWallets.map((w) =>
            w.signing.get_nonces_msg_for_messages([file])
          )
        );

        const partialSigs = await Promise.all(
          signingWallets.map((w) =>
            w.signing.get_partial_signatures([file], noncesMsgs)
          )
        );

        const fileSha256Hash = new Uint8Array(
          await crypto.subtle.digest("SHA-256", file.buffer)
        );
        const signaturesPerFiles = await Promise.all(
          signingWallets.map((w) =>
            w.signing.combine_partial_signatures_for_multiple_messages(
              [fileSha256Hash],
              partialSigs
            )
          )
        );

        const signature = signaturesPerFiles[0][0];

        for (const sigs of signaturesPerFiles) {
          assert.deepStrictEqual(
            sigs[0],
            signature,
            "Combined signatures from different wallets do not match"
          );
        }

        {
          const pubPem = exportEd25519PublicKey(pubkey);
          const publicKey = createPublicKey(pubPem);
          const ok = verify(null, file, publicKey, signature);
          assert.strictEqual(ok, true, "Signature verification failed");
        }
      }

      {
        const signingWallets = wallets.slice(0, threshold);

        const files = [
          new Uint8Array([10, 9, 8, 7, 6, 5, 4, 3, 2, 1]),
          new Uint8Array([1, 3, 5, 7, 9, 11, 13, 15, 17, 19]),
          new Uint8Array([2, 4, 6, 8, 10, 12, 14, 16, 18, 20]),
          new Uint8Array([255, 254, 253, 252, 251, 250, 249, 248, 247, 246]),
        ];

        const noncesMsgs = await Promise.all(
          signingWallets.map((w) =>
            w.signing.get_nonces_msg_for_messages(files)
          )
        );

        const partialSigs = await Promise.all(
          signingWallets.map((w) =>
            w.signing.get_partial_signatures(files, noncesMsgs)
          )
        );

        const fileSha256Hashes = await Promise.all(
          files.map((file) => crypto.subtle.digest("SHA-256", file.buffer))
        );

        const signaturesPerFiles = await Promise.all(
          signingWallets.map((w) =>
            w.signing.combine_partial_signatures_for_multiple_messages(
              fileSha256Hashes.map((b) => new Uint8Array(b)),
              partialSigs
            )
          )
        );
        for (let fileIndex = 0; fileIndex < files.length; fileIndex++) {
          // Signature of the first wallet
          const signature = signaturesPerFiles[0][fileIndex];

          for (const sigs of signaturesPerFiles) {
            assert.deepStrictEqual(
              sigs[fileIndex],
              signature,
              "Combined signatures from different wallets do not match"
            );
          }

          const file = files[fileIndex];
          {
            const pubPem = exportEd25519PublicKey(pubkey);
            const publicKey = createPublicKey(pubPem);
            const ok = verify(null, file, publicKey, signature);
            assert.strictEqual(ok, true, "Signature verification failed");
          }
        }
      }

      {
        const sender_x25519ephemeralsecret = new Uint8Array(
          hex_to_array(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
          )
        );
        assert.strictEqual(sender_x25519ephemeralsecret.length, 32);

        const sender_x25519emphemeralpublickey = x25519secretToPublicKey(
          sender_x25519ephemeralsecret
        );

        const wallet_x25519pubkey = ed25519pointToX25519point(
          new Uint8Array(pubkey)
        );

        const sender_shared_secret = x25519sharedSecret(
          sender_x25519ephemeralsecret,
          wallet_x25519pubkey
        );

        const decryptingWallets = wallets.slice(0, threshold);

        const derivedSecretsMsgs = decryptingWallets.map((w) =>
          w.x25519.get_parital_derived_secrets(sender_x25519emphemeralpublickey)
        );

        const wallets_shared_secrets = decryptingWallets.map((w) =>
          w.x25519.join_derived_secrets(derivedSecretsMsgs)
        );
        const wallet_shared_secret = wallets_shared_secrets[0];
        for (const ws of wallets_shared_secrets) {
          assert.deepStrictEqual(
            ws,
            wallet_shared_secret,
            "Combined x25519 shared secrets from different wallets do not match"
          );
        }
        assert.deepStrictEqual(
          wallet_shared_secret,
          sender_shared_secret,
          "Combined x25519 shared secret does not match sender's computed shared secret"
        );
      }
    });
  }
});
