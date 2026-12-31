import { copyFile, mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";

import {
  type BrowserContext,
  type Locator,
  type Page,
  type TestInfo,
  test as base,
  expect,
} from "@playwright/test";

function setting(name: string): string {
  const value = process.env[name];
  if (value === undefined) throw new Error(`set ${name}, as tools/smoke/run.sh does`);
  return value;
}

export interface Account {
  email: string;
  password: string;
}

export function account(role: "ADMIN" | "VIEWER"): Account {
  return {
    email: setting(`ILUNE_BROWSER_${role}_EMAIL`),
    password: setting(`ILUNE_BROWSER_${role}_PASSWORD`),
  };
}

/** An address without its query and fragment, which can carry codes and tokens. */
function without(address: string): string {
  const url = new URL(address);
  return `${url.origin}${url.pathname}`;
}

/** Records everything that a person would see as a fault, on every page of the context. */
function watch(context: BrowserContext, faults: string[]) {
  // A blocked request, such as by the content security policy, is a console error.
  context.on("console", (message) => {
    if (message.type() === "error") faults.push(`console: ${message.text()}`);
  });
  context.on("weberror", (error) => faults.push(`page error: ${error.error().message}`));
  context.on("requestfailed", (request) => {
    const why = request.failure()?.errorText ?? "";
    faults.push(`request failed: ${request.method()} ${without(request.url())} ${why}`);
  });
  context.on("response", (response) => {
    if (response.status() >= 400) {
      faults.push(`answered ${response.status()}: ${without(response.url())}`);
    }
  });
}

/**
 * The trace holds the steps, the console and screenshots, but no DOM snapshots and so no network
 * traffic, whose headers carry the ID token. It starts after the sign-in, which types the password,
 * and stops before the sign-out, whose address carries the ID token.
 */
class Recording {
  private readonly context: BrowserContext;
  private readonly testInfo: TestInfo;
  private running = false;
  private saved: string | undefined;

  constructor(context: BrowserContext, testInfo: TestInfo) {
    this.context = context;
    this.testInfo = testInfo;
  }

  async start() {
    await this.context.tracing.start({ screenshots: true, snapshots: false });
    this.running = true;
  }

  async stop() {
    if (!this.running) return;
    this.running = false;
    this.saved = this.testInfo.outputPath("trace.zip");
    await this.context.tracing.stop({ path: this.saved });
  }

  /** Copies the screenshot, the trace and the faults to where they are kept. */
  async keep(page: Page, faults: string[]) {
    await this.stop();
    // The script searches this folder for secrets before it keeps any of it.
    const results = setting("ILUNE_BROWSER_RESULTS");
    const folder = join(results, this.testInfo.title.replaceAll(/[^a-z0-9]+/gi, "-"));
    await mkdir(folder, { recursive: true });
    await writeFile(join(folder, "faults.txt"), faults.map((fault) => `${fault}\n`).join(""));
    await page.screenshot({ path: join(folder, "screen.png"), fullPage: true });
    if (this.saved !== undefined) await copyFile(this.saved, join(folder, "trace.zip"));
  }
}

export const test = base.extend<{ faults: string[]; recording: Recording }>({
  faults: async ({ context }, use) => {
    const faults: string[] = [];
    watch(context, faults);
    await use(faults);
  },
  recording: async ({ context, page, faults }, use, testInfo) => {
    const recording = new Recording(context, testInfo);
    await use(recording);
    if (testInfo.status === testInfo.expectedStatus) await recording.stop();
    else await recording.keep(page, faults);
  },
});

/** Playwright puts what it types into its error, so the error for a password is replaced. */
async function typePassword(field: Locator, password: string) {
  const typed = await field.fill(password).then(
    () => true,
    () => false,
  );
  if (!typed) throw new Error("could not type the password on the sign-in page");
}

/** Signs in on the sign-in provider's own page, as a person does. */
export async function signIn(page: Page, { email, password }: Account) {
  await page.getByLabel("Email").fill(email);
  await typePassword(page.getByLabel("Password"), password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible();
}

/** Signs out, and checks that the sign-in provider asks for the password again. */
export async function signOut(page: Page) {
  await page.getByRole("button", { name: /account menu$/ }).click();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Signed out" })).toBeVisible();
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByLabel("Password")).toBeVisible();
}

/** Waits until the page shows its data, then checks that nothing went wrong on the way. */
export async function settled(page: Page, faults: string[]) {
  await expect(page.getByText(/^Loading/)).toHaveCount(0);
  await expect(page.locator(".problem")).toHaveCount(0);
  expect(faults).toEqual([]);
}
