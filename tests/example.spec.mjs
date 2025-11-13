import { test, expect } from "@playwright/test";

test("Basic workflow", async ({ page: page1, browser }) => {
  await page1.goto("");

  const page2 = await browser.newPage();
  await page2.goto("");

  const page3 = await browser.newPage();
  await page3.goto("");

  // Expect a title "to contain" a substring.
  for (const [page, name, privKey, privSigningKey] of /** @type {const} */ ([
    [
      page1,
      "W1",
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabb",
    ],
    [
      page2,
      "W2",
      "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      "ccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccdd",
    ],
    [
      page3,
      "W3",
      "d91dcc2ced89561757b66264705b46f4817f5aeb385fe27b9d22013c1a138409",
      "d91dcc2ced89561757b66264705b46f4817f5aeb385fe27b9d22013c1a138419",
    ],
  ])) {
    await expect(page).toHaveTitle(/Poly Key/);

    await page.getByRole("button", { name: "Create New Wallet" }).click();

    await page.getByRole("textbox", { name: "name" }).fill(name);

    await page.getByText("Generate private keys").click();

    await page.getByRole("textbox", { name: "private" }).fill(privKey);
    await page.getByRole("textbox", { name: "signing" }).fill(privSigningKey);
  }

  await page3.getByPlaceholder("Enter encryption").fill("1234");
  await page3.getByPlaceholder("Repeat encryption").fill("1234");

  for (const p of [page1, page2, page3]) {
    await p.getByRole("button", { name: "Next" }).click();
  }

  await page3.getByRole("textbox").fill("1234");
  await page3.getByRole("button", { name: "Next" }).click();

  for (const kexRound of [1, 2, 3]) {
    await test.step("Key exchange round " + kexRound, async () => {
      await test.step("Wait for headers " + kexRound, async () => {
        for (const p of [page1, page2, page3]) {
          await expect(
            p.getByRole("heading", { name: `round ${kexRound}` })
          ).toBeVisible();
        }
      });

      const msg1 = await page1
        .getByRole("textbox", { name: "your" })
        .inputValue();
      const msg2 = await page2
        .getByRole("textbox", { name: "your" })
        .inputValue();
      const msg3 = await page3
        .getByRole("textbox", { name: "your" })
        .inputValue();

      console.info({ msg1, msg2, msg3, kexRound });

      for (const p of [page1, page2, page3]) {
        await p
          .getByRole("textbox", { name: "other" })
          .fill([msg1, msg2, msg3].join("\n"));
      }

      if (kexRound === 1) {
        for (const p of [page1, page2, page3]) {
          await p.getByText("2-of-3").click();
        }
      }

      for (const p of [page1, page2, page3]) {
        const pageIdx = [page1, page2, page3].indexOf(p) + 1;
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
                    name: kexRound === 3 ? "is ready" : `round ${kexRound + 1}`,
                  })
                  .isVisible();
                console.info(
                  `Page ${pageIdx} round ${kexRound} -> ${
                    kexRound + 1
                  }: ${isVisible}`
                );
                return isVisible;
              },
              {
                message: `P ${pageIdx}, wait next ${kexRound + 1}`,
                timeout: 10000,
                intervals: [100],
              }
            )
            .toBe(true);
        });
      }
    });
  }

  await test.step("Export certificate", async () => {
    await page1.getByRole("button", { name: "Export PGP certificate" }).click();
    await page2.getByRole("button", { name: "Export PGP certificate" }).click();

    await page1.getByRole("button", { name: "Next" }).click();
    await page2.getByRole("button", { name: "Next" }).click();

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

    await page1.getByRole("button", { name: "Download" }).click();

    await page1.getByRole("button", { name: "Done" }).click();

    await page2.getByRole("button", { name: "Cancel" }).click();
  });
});
