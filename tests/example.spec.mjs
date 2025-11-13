import { test, expect } from "@playwright/test";

test("has title", async ({ page: page1, browser }) => {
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
          await p
            .getByRole("heading", { name: `round ${kexRound}` })
            .isVisible();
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
        await p.getByRole("button", { name: "Next" }).click();
      }
    });
  }

  await page1.getByRole("button", { name: "Finalize Wallet" }).click();
});
