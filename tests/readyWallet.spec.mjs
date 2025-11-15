import { test, expect } from "@playwright/test";
import { execSync, spawnSync } from "node:child_process";
import { mkdtemp, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

test("Wallet operations", async ({ page: page1, browser }) => {
  await page1.goto("");

  const page2 = await browser.newPage();
  await page2.goto("");

  for (const [p, name] of /** @type {const} */ ([
    [page1, "W1"],
    [page2, "W2"],
  ])) {
    await test.step(`Import wallet ${name} from fixtures`, async () => {
      const importFilePath = path.join(
        "tests",
        "fixtures",
        name + ".walletexport"
      );

      const fileChooserPromise = p.waitForEvent("filechooser");
      await p.getByRole("button", { name: "Import" }).click();
      const fileChooser = await fileChooserPromise;
      await fileChooser.setFiles(importFilePath);
      await p.getByRole("button", { name }).click();
    });
  }

  let certificatePath = "";
  await test.step("Export certificate", async () => {
    await page1.getByRole("button", { name: "Export PGP certificate" }).click();
    await page2.getByRole("button", { name: "Export PGP certificate" }).click();

    await page1.getByRole("button", { name: "Next" }).click();
    await page2.getByRole("button", { name: "Next" }).click();

    await nonceAndSigExchange(page1, page2);

    const certDownloadP = page1.waitForEvent("download");
    await page1.getByRole("button", { name: "Download" }).click();
    certificatePath = await (await certDownloadP).path();
    console.info(`Downloaded file path: ${certificatePath}`);

    await page1.getByRole("button", { name: "Done" }).click();
  });

  const tmpDir = mkdtempSync(path.join(tmpdir(), "polykey-gpg-"));
  console.info("Using temp GPG home:", tmpDir);

  let pgpMsgEncrypted = "";
  await test.step("Use GPG to encrypt message", async () => {
    await new Promise((resolve) => setTimeout(resolve, 1));

    const importCmd = spawnSync(
      "gpg",
      ["--batch", "--yes", "--import", certificatePath],
      {
        env: {
          GNUPGHOME: tmpDir,
        },
      }
    );
    if (importCmd.status !== 0) {
      console.error("GPG import stderr:", importCmd.stderr.toString());
      throw new Error("GPG import failed");
    }
    console.info(importCmd.stdout.toString());

    const allKeysStr = spawnSync("gpg", ["--list-keys", "--with-colons"], {
      env: {
        GNUPGHOME: tmpDir,
      },
    }).stdout.toString();

    // Get the last key fingerprint, it is x25519 key
    const match = allKeysStr.match(/([0-9A-F]{40})/g)?.pop();
    console.info("GPG keys:\n", allKeysStr);
    console.info("Extracted fingerprint:", match);

    if (!match) {
      throw new Error("Failed to extract GPG key fingerprint");
    }

    await new Promise((resolve) => setTimeout(resolve, 1));

    const enc = spawnSync(
      "gpg",
      [
        "--batch",
        "--yes",
        "--trust-model",
        "always",
        "--encrypt",
        "--armor",
        "-r",
        match,
      ],
      {
        input: "Hello, world!",
        env: {
          GNUPGHOME: tmpDir,
        },
      }
    );
    if (enc.status !== 0) {
      console.error("GPG encrypt stderr:", enc.stderr.toString());
      throw new Error("GPG encrypt failed");
    }
    console.info("GPG encrypted message:\n", enc.stdout.toString());
    pgpMsgEncrypted = enc.stdout.toString();
  });

  await test.step("Decrypt PGP message", async () => {
    await page1.getByRole("button", { name: "Decrypt PGP message" }).click();
    await page2.getByRole("button", { name: "Decrypt PGP message" }).click();

    await page1
      .getByRole("textbox", { name: "PGP Message" })
      .fill(pgpMsgEncrypted);
    await page2
      .getByRole("textbox", { name: "PGP Message" })
      .fill(pgpMsgEncrypted);

    await page1.getByRole("button", { name: "Next" }).click();
    await page2.getByRole("button", { name: "Next" }).click();

    const partialSecret1 = await page1
      .getByRole("textbox", { name: "your" })
      .inputValue();
    const partialSecret2 = await page2
      .getByRole("textbox", { name: "your" })
      .inputValue();
    await page1
      .getByRole("textbox", { name: "other" })
      .fill([partialSecret1, partialSecret2].join("\n"));

    await page1.getByRole("button", { name: "Next" }).click();

    await page2.getByRole("button", { name: "Cancel" }).click();

    const decryptedMessage = await page1
      .getByRole("textbox", { name: "Decrypted Message" })
      .inputValue();
    console.info("Decrypted message:", decryptedMessage);
    expect(decryptedMessage).toBe("Hello, world!");

    await page1.getByRole("button", { name: "Done" }).click();
  });

  await test.step("Sign a message", async () => {
    await page1.getByRole("button", { name: "Sign PGP Message" }).click();
    await page2.getByRole("button", { name: "Sign PGP Message" }).click();

    const messageToSign = "Hello from PolyKey";

    await page1.getByRole("textbox", { name: "Message" }).fill(messageToSign);
    await page2.getByRole("textbox", { name: "Message" }).fill(messageToSign);

    await page1.getByRole("button", { name: "Next" }).click();
    await page2.getByRole("button", { name: "Next" }).click();

    await nonceAndSigExchange(page1, page2);

    const signedMessage = await page1
      .getByRole("textbox", { name: "Message" })
      .inputValue();
    console.info("Signed message:\n", signedMessage);
    await page1.getByRole("button", { name: "Done" }).click();
    expect(signedMessage).toContain("BEGIN PGP SIGNATURE");

    await test.step("Verify signed message with GPG", async () => {
      await new Promise((resolve) => setTimeout(resolve, 1));
      const fsPath = path.join(tmpDir, "signed_msg.asc");
      writeFileSync(fsPath, signedMessage, "utf-8");
      const verify = spawnSync(
        "gpg",
        ["--verify", "--trust-model", "always", fsPath],
        {
          env: {
            GNUPGHOME: tmpDir,
          },
        }
      );
      if (verify.status !== 0) {
        console.error("GPG verify stderr:", verify.stderr.toString());
        throw new Error("GPG verify failed");
      }
      const verifyStatus = verify.stderr.toString();
      console.info("GPG verify status:\n", verifyStatus);
      expect(verifyStatus).toContain("Good signature from");
    });
  });
});

/**
 *
 * @param {import("@playwright/test").Page} page1
 * @param {import("@playwright/test").Page} page2
 */
async function nonceAndSigExchange(page1, page2) {
  await test.step("Nonce and signature exchange", async () => {
    await expect
      .poll(() => page1.getByRole("textbox", { name: "your" }).inputValue(), {})
      .not.toContain("calculating");
    await expect
      .poll(() => page2.getByRole("textbox", { name: "your" }).inputValue(), {})
      .not.toContain("calculating");

    const nonce1 = await page1
      .getByRole("textbox", { name: "your" })
      .inputValue();
    const nonce2 = await page2
      .getByRole("textbox", { name: "your" })
      .inputValue();
    await page1
      .getByRole("textbox", { name: "other" })
      .fill([nonce1, nonce2].join("\n"));
    await page2
      .getByRole("textbox", { name: "other" })
      .fill([nonce1, nonce2].join("\n"));

    await page1.getByRole("button", { name: "Next" }).click();
    await page2.getByRole("button", { name: "Next" }).click();

    await expect
      .poll(() => page1.getByRole("textbox", { name: "your" }).inputValue(), {})
      .not.toContain("calculating");
    await expect
      .poll(() => page2.getByRole("textbox", { name: "your" }).inputValue(), {})
      .not.toContain("calculating");

    const partialSig1 = await page1
      .getByRole("textbox", { name: "your" })
      .inputValue();
    const partialSig2 = await page2
      .getByRole("textbox", { name: "your" })
      .inputValue();
    await page1
      .getByRole("textbox", { name: "other" })
      .fill([partialSig1, partialSig2].join("\n"));

    await page1.getByRole("button", { name: "Next" }).click();
    await page2.getByRole("button", { name: "Cancel" }).click();
  });
}
