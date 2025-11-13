import { test, expect } from "@playwright/test";

test("has title", async ({ page: page1, browser }) => {
  await page1.goto("");

  const page2 = await browser.newPage();
  await page2.goto("");

  const page3 = await browser.newPage();
  await page3.goto("");

  // Expect a title "to contain" a substring.
  for (const [page, index] of [page1, page2, page3].map(
    (p, i) => /** @type {const} */ ([p, i + 1])
  )) {
    await expect(page).toHaveTitle(/Poly Key/);

    await page.getByRole("button", { name: "Create New Wallet" }).click();

    await page.getByRole("textbox", { name: "name" }).fill("W1");

    await page.getByText("Generate private keys").click();

    await page.getByRole("textbox", { name: "private" }).fill("W1 priv");
    await page.getByRole("textbox", { name: "signing" }).fill("W1 signing");
  }
});
