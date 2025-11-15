import { test, expect } from "@playwright/test";
import { execSync, spawnSync } from "node:child_process";
import { mkdtemp, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

test("Full workflow", async ({ page: page1, browser }) => {
  await page1.goto("");

  const page2 = await browser.newPage();
  await page2.goto("");

  const page3 = await browser.newPage();
  await page3.goto("");

  const page4 = await browser.newPage();
  await page4.goto("");

  await test.step("Setup wallets", async () => {
    // Expect a title "to contain" a substring.
    for (const [
      page,
      name,
      privKey,
      privSigningKey,
      password,
      saveToLocal,
    ] of /** @type {const} */ ([
      [
        page1,
        "W1",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabb",
        "",
        true,
      ],
      [
        page2,
        "W2",
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "ccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccdd",
        "",
        false,
      ],
      [page3, "W3", "", "", "1234", true],
      [page4, "W4", "", "", "4321", false],
    ])) {
      await expect(page).toHaveTitle(/Poly Key/);

      await page.getByRole("button", { name: "Create New Wallet" }).click();

      await page.getByRole("textbox", { name: "name" }).fill(name);

      if (privKey && privSigningKey) {
        await page.getByText("Generate private keys").click();
        await page.getByRole("textbox", { name: "private" }).fill(privKey);
        await page
          .getByRole("textbox", { name: "signing" })
          .fill(privSigningKey);
      }

      if (password) {
        await page.getByPlaceholder("Enter encryption").fill(password);
        await page.getByPlaceholder("Repeat encryption").fill(password);
      }

      if (!saveToLocal) {
        await page.getByText("Save in browser").click();
      }

      if (saveToLocal) {
        expect(
          page.getByRole("checkbox", { name: "Save in browser" })
        ).toBeChecked();
      } else {
        expect(
          page.getByRole("checkbox", { name: "Save in browser" })
        ).not.toBeChecked();
      }
    }

    for (const p of [page1, page2, page3, page4]) {
      await p.getByRole("button", { name: "Next" }).click();
    }

    await page3.getByRole("textbox").fill("1234");
    await page3.getByRole("button", { name: "Next" }).click();

    await page4.getByRole("textbox").fill("4321");
    await page4.getByRole("button", { name: "Next" }).click();

    const kexRounds = [1, 2, 3, 4, null];
    for (let i = 0; i < kexRounds.length - 1; i++) {
      const kexRound = kexRounds[i];
      const nextRound = kexRounds[i + 1];

      const isLastKexRound = nextRound === null;
      const isReady = i === kexRounds.length - 1;
      const currentHeader = isReady ? "is ready" : `round ${kexRound}`;
      const nextRoundHeader = isLastKexRound
        ? "is ready"
        : `round ${nextRound}`;

      await test.step(`Setup round ${kexRound}`, async () => {
        await test.step(`Wait for headers ${kexRound}`, async () => {
          for (const p of [page1, page2, page3, page4]) {
            await expect(
              p.getByRole("heading", { name: currentHeader })
            ).toBeVisible();
          }
        });

        for (const [p, pageIdx] of [page1, page2, page3, page4].map(
          (p, i) => /** @type {const} */ ([p, i + 1])
        )) {
          if (pageIdx === 2 || pageIdx === 4) {
            await test.step(`Wallet ${pageIdx} export/import`, async () => {
              const downloadPromise = p.waitForEvent("download");
              await p.getByRole("button", { name: "Export" }).click();
              const exportFilePath = await (await downloadPromise).path();
              await p.goto("");

              await expect(p.getByText("Works with PGP")).toBeVisible();

              let saveToStorageDialogHandled = false;
              const onDialog = (
                /** @type {import("@playwright/test").Dialog} */ dialog
              ) => {
                console.log(`DIALOG message:`, dialog.message());
                if (dialog.message().includes("storage")) {
                  saveToStorageDialogHandled = true;
                  return dialog.dismiss();
                } else if (dialog.message().includes("password")) {
                  return dialog.accept("" + (pageIdx === 4 ? "4321" : ""));
                } else {
                  throw new Error("Unexpected dialog: " + dialog.message());
                }
              };

              p.on("dialog", onDialog);

              const fileChooserPromise = p.waitForEvent("filechooser");
              await p.getByRole("button", { name: "Import" }).click();
              const fileChooser = await fileChooserPromise;
              await fileChooser.setFiles(exportFilePath);
              await expect(
                p.getByRole("button", { name: `W${pageIdx}` })
              ).toBeVisible();
              expect(saveToStorageDialogHandled).toBe(true);

              p.off("dialog", onDialog);

              await p.getByRole("button", { name: `W${pageIdx}` }).click();
              if (pageIdx === 4) {
                await p.getByRole("textbox", { name: "password" }).fill("4321");
                await p.getByRole("button", { name: "next" }).click();
              }
            });
          } else {
            await test.step(`Wallet ${pageIdx} reload to check persistance`, async () => {
              await p.reload();
              await p.getByRole("button", { name: `W${pageIdx}` }).click();
              if (pageIdx === 3) {
                await p.getByRole("textbox", { name: "password" }).fill("1234");
                await p.getByRole("button", { name: "next" }).click();
              }
              await expect(
                p.getByRole("heading", { name: currentHeader })
              ).toBeVisible();
            });
          }
        }

        if (kexRound !== null) {
          await test.step(`Kex ${kexRound}`, async () => {
            const msg1 = await page1
              .getByRole("textbox", { name: "your" })
              .inputValue();
            const msg2 = await page2
              .getByRole("textbox", { name: "your" })
              .inputValue();
            const msg3 = await page3
              .getByRole("textbox", { name: "your" })
              .inputValue();
            const msg4 = await page4
              .getByRole("textbox", { name: "your" })
              .inputValue();

            // console.info({ msg1, msg2, msg3, msg4, kexRound });

            for (const p of [page1, page2, page3, page4]) {
              await p
                .getByRole("textbox", { name: "other" })
                .fill([msg1, msg2, msg3, msg4].join("\n"));
            }

            if (kexRound === 1) {
              for (const p of [page1, page2, page3, page4]) {
                await p.getByText("2-of-4").click();
              }
            }

            for (const [p, pageIdx] of [page1, page2, page3, page4].map(
              (p, i) => /** @type {const} */ ([p, i + 1])
            )) {
              await test.step(`Page ${pageIdx} click Next on round ${kexRound}`, async () => {
                // Need to poll because wallet is saving previous state, it takes time
                // Very hacky
                await expect
                  .poll(
                    async () => {
                      const btn = p.getByRole("button", { name: "Next" });
                      if (await btn.isVisible()) {
                        await btn.click();
                      }
                      const isVisible = await p
                        .getByRole("heading", {
                          name: isLastKexRound
                            ? "is ready"
                            : `round ${kexRound + 1}`,
                        })
                        .isVisible();
                      // console.info(
                      //   `Page ${pageIdx} round ${kexRound} -> ${
                      //     kexRound + 1
                      //   }: ${isVisible}`
                      // );
                      return isVisible;
                    },
                    {
                      message: `P ${pageIdx}, expecting ${
                        isLastKexRound ? "is ready" : `round ${kexRound + 1}`
                      }`,
                      timeout: 10000,
                      intervals: [100],
                    }
                  )
                  .toBe(true);
              });
            }
          });
        }
      });
    }
  });

  /*
  await test.step("Reloading wallet 2 to check persistence", async () => {
    await page2.reload();
    await page2.getByRole("button", { name: "W2" }).click();
    await expect(page2.getByText("is ready")).toBeVisible();
  });

  await test.step("Reloading wallet 3 to check persistence", async () => {
    await page3.reload();
    await page3.getByRole("button", { name: "W3" }).click();
    await page3.getByRole("textbox", { name: "password" }).fill("1234");
    await page3.getByRole("button", { name: "next" }).click();
    await expect(page3.getByText("is ready")).toBeVisible();
  });
  */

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
