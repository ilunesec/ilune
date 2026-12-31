import { readFile } from "node:fs/promises";

import { type Page, expect } from "@playwright/test";

import { account, settled, signIn, signOut, test } from "./fixtures.ts";

// What the smoke script's seed and scan leave behind.
const SOURCE = "smoke-vault";
const IDENTITY = "smoke-app";
const SECRET = "smoke/database";

const heading = (page: Page, name: string) => page.getByRole("heading", { level: 1, name });

const section = (page: Page, name: string) =>
  page.getByRole("navigation", { name: "Main" }).getByRole("link", { name });

/** The actions that a Viewer must not be offered, each on the page where a higher role has it. */
const restricted = (page: Page) => ({
  userManagement: section(page, "User management"),
  assignOwner: page.getByRole("button", { name: "Assign an owner" }),
  newSource: page.getByRole("link", { name: "Set up a new source" }),
  disableSource: page.getByRole("button", { name: "Disable" }),
  deleteSource: page.getByRole("button", { name: "Delete" }),
});

/** Opens the overview, an identity with its access graph, and the reports. */
async function readPages(page: Page, faults: string[], offered: number) {
  const actions = restricted(page);
  await settled(page, faults);
  await expect(actions.userManagement).toHaveCount(offered);

  await section(page, "Identities").click();
  const identity = page.getByRole("link", { name: IDENTITY });
  await expect(identity).toBeVisible();
  await settled(page, faults);
  await expect(actions.newSource).toHaveCount(offered);

  await identity.click();
  await expect(heading(page, IDENTITY)).toBeVisible();
  await expect(page.getByRole("heading", { name: "Ownership" })).toBeVisible();
  await settled(page, faults);
  await expect(actions.assignOwner).toHaveCount(offered);

  await page.getByRole("tab", { name: "Graph" }).click();
  await expect(page.getByRole("button", { name: `${IDENTITY}. Show details` })).toBeVisible();
  await settled(page, faults);

  await section(page, "Reports").click();
  await page.getByRole("button", { name: "View Credential expiry" }).click();
  await expect(page.getByRole("cell", { name: SECRET })).toBeVisible();
  await settled(page, faults);
}

/** Opens the list of sources and the source. */
async function readSources(page: Page, faults: string[], offered: number) {
  const actions = restricted(page);
  await section(page, "Scanner & Sources").click();
  await page.getByRole("link", { name: "Source configurations" }).click();
  const source = page.getByRole("link", { name: SOURCE });
  await expect(source).toBeVisible();
  await settled(page, faults);
  await expect(actions.newSource).toHaveCount(offered);

  await source.click();
  await expect(heading(page, SOURCE)).toBeVisible();
  await settled(page, faults);
  await expect(actions.disableSource).toHaveCount(offered);
  await expect(actions.deleteSource).toHaveCount(offered);
}

/** Downloads the credential expiry report and returns the file's text. */
async function downloadCSV(page: Page): Promise<string> {
  await section(page, "Reports").click();
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download CSV of Credential expiry" }).click();
  return readFile(await (await download).path(), "utf8");
}

test("an administrator signs in, reads the pages and signs out", async ({
  page,
  faults,
  recording,
}) => {
  await page.goto("/");
  await signIn(page, account("ADMIN"));
  await recording.start();
  await readPages(page, faults, 1);
  await readSources(page, faults, 1);
  const csv = await downloadCSV(page);
  expect(csv.split("\n")[0]).toContain("name");
  expect(csv).toContain(SECRET);
  await section(page, "User management").click();
  await expect(heading(page, "User management")).toBeVisible();
  await settled(page, faults);
  await recording.stop();
  await signOut(page);
  expect(faults).toEqual([]);
});

test("a viewer sees no action that needs a higher role", async ({ page, faults, recording }) => {
  await page.goto("/");
  await signIn(page, account("VIEWER"));
  await recording.start();
  await readPages(page, faults, 0);
  await readSources(page, faults, 0);
  await page.goto("/access/users");
  await expect(heading(page, "Overview")).toBeVisible();
  await settled(page, faults);
  await recording.stop();
  await signOut(page);
  expect(faults).toEqual([]);
});
