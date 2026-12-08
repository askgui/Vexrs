import { spawn } from "node:child_process";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "..");
const repoRoot = path.resolve(webDir, "../../..");

const API_ADDR = "127.0.0.1:18080";
const API_URL = `http://${API_ADDR}`;
const WEB_PORT = 15173;
const WEB_URL = `http://127.0.0.1:${WEB_PORT}`;

async function waitForHttp(url, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      await fetch(url);
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 250));
    }
  }
  throw new Error(`Timed out waiting for ${url}`);
}

function killTree(child) {
  if (!child || child.killed) return;
  if (process.platform === "win32") {
    spawn("taskkill", ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore" });
  } else {
    child.kill("SIGTERM");
  }
}

async function launchBrowser() {
  try {
    return await chromium.launch({ headless: true });
  } catch {
    return await chromium.launch({ channel: "chrome", headless: true });
  }
}

async function main() {
  const serverExe = path.join(
    repoRoot,
    "target",
    "debug",
    process.platform === "win32" ? "notes-server.exe" : "notes-server",
  );
  const server = spawn(serverExe, [], {
    cwd: repoRoot,
    env: {
      ...process.env,
      VEXRS_ADDR: API_ADDR,
      VEXRS_ALLOWED_ORIGINS: WEB_URL,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });

  const web = spawn(
    process.platform === "win32" ? "pnpm.cmd" : "pnpm",
    ["exec", "vite", "preview", "--host", "127.0.0.1", "--port", String(WEB_PORT), "--strictPort"],
    {
      cwd: webDir,
      shell: process.platform === "win32",
      stdio: ["ignore", "pipe", "pipe"],
    },
  );

  let browser;
  try {
    await waitForHttp(`${API_URL}/`, 20_000);
    await waitForHttp(WEB_URL, 20_000);

    browser = await launchBrowser();
    const page = await browser.newPage();
    await page.addInitScript((apiUrl) => {
      window.__VEXRS_API_URL__ = apiUrl;
    }, API_URL);

    const consoleErrors = [];
    page.on("pageerror", (err) => consoleErrors.push(err.message));

    await page.goto(WEB_URL, { waitUntil: "networkidle" });

    // 1. Create a note in acme/prod as member (ana)
    await page.getByTestId("note-title").fill("Browser Note");
    await page.getByTestId("note-body").fill("from real chromium");
    await page.getByTestId("create-note-btn").click();
    await page.getByTestId("action-status").filter({ hasText: "created" }).waitFor();

    const listTextAcme = await page.getByTestId("notes-list").innerText();
    assert.match(listTextAcme, /Browser Note/);

    // 2. Switch to globex/prod: cross-tenant isolation hides Acme's note
    await page.getByTestId("select-org").selectOption("globex");
    await page.waitForFunction(() => {
      const el = document.querySelector('[data-testid="notes-list"]');
      return el && el.textContent.trim() === "";
    });

    // 3. Switch back to acme/prod and attempt DeleteNote as Member -> PermissionDenied (code 7)
    await page.getByTestId("select-org").selectOption("acme");
    await page.getByText("Browser Note").waitFor();
    await page.locator('[data-testid^="delete-note-"]').first().click();
    await page.getByTestId("action-status").filter({ hasText: /^delete-error:7:/ }).waitFor();
    const deleteErr = await page.getByTestId("action-status").innerText();
    assert.match(deleteErr, /^delete-error:7:/);

    // 4. Switch to Anonymous -> Unauthenticated (code 16)
    await page.getByTestId("select-token").selectOption("");
    await page.getByTestId("query-error").waitFor();
    const anonErr = await page.getByTestId("query-error").innerText();
    assert.match(anonErr, /^query-error:16:/);

    // 5. Switch to Author Admin (ana as admin) and delete the note successfully
    await page.getByTestId("select-token").selectOption("demo:ana:admin");
    await page.getByText("Browser Note").waitFor();
    await page.locator('[data-testid^="delete-note-"]').first().click();
    await page.getByTestId("action-status").filter({ hasText: "deleted" }).waitFor();
    await page.waitForFunction(() => {
      const el = document.querySelector('[data-testid="notes-list"]');
      return el && el.textContent.trim() === "";
    });

    assert.equal(consoleErrors.length, 0, `Unexpected page errors: ${consoleErrors.join("; ")}`);
    console.log("Browser E2E passed: gRPC-Web create, cross-tenant isolation, RBAC deny, anonymous deny, admin delete.");
  } finally {
    if (browser) await browser.close();
    killTree(web);
    killTree(server);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
