import { test, expect } from "@playwright/test";
import { execSync, spawnSync } from "node:child_process";
import {
  copyFileSync,
  mkdtemp,
  mkdtempSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

test("Setup 4 wallets", async ({ page: page1, browser }) => {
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
    for (let i = 0; i < kexRounds.length; i++) {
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
              await p.getByRole("button", { name: "⤓ Export" }).click();
              const exportFilePath = await (await downloadPromise).path();
              await p.goto("");

              {
                const stageFileName = path.join(
                  "tests",
                  "fixtures",
                  "tmp",
                  `W${pageIdx}-kex${kexRound || "ready"}.multisigwalletexport`
                );
                copyFileSync(exportFilePath, stageFileName);
              }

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
            {
              // Just to save the wallet state for developing
              const downloadPromise = p.waitForEvent("download");
              await p.getByRole("button", { name: "⤓ Export" }).click();
              const exportFilePath = await (await downloadPromise).path();
              await p.goto("");

              {
                const stageFileName = path.join(
                  "tests",
                  "fixtures",
                  "tmp",
                  `W${pageIdx}-kex${kexRound || "ready"}.multisigwalletexport`
                );
                copyFileSync(exportFilePath, stageFileName);
              }
            }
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

  await test.step("Exporting W1 and W2 wallets", async () => {
    // Use this to generate fixture wallets
    // Just move from temp into fixtures
    for (const [p, name] of /** @type {const} */ ([
      [page1, "W1"],
      [page2, "W2"],
    ])) {
      const downloadPromise = p.waitForEvent("download");
      await p.getByRole("button", { name: "⤓ Export" }).click();
      const exportFilePath = await (await downloadPromise).path();
      console.log(`Exported wallet ${name} to ${exportFilePath}`);
      renameSync(
        exportFilePath,
        path.join("tests", "fixtures", "tmp", name + ".walletexport")
      );
    }
  });
});
