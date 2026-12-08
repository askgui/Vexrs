import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const playgroundDir = path.resolve(__dirname, "..");
const repoRoot = path.resolve(playgroundDir, "../..");
const playwrightEntry = pathToFileURL(
  path.join(repoRoot, "examples", "notes", "web", "node_modules", "playwright", "index.mjs"),
).href;
const { chromium } = await import(playwrightEntry);

const API_ADDR = "127.0.0.1:18082";
const API_URL = `http://${API_ADDR}`;
const WEB_PORT = 15175;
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

  const viteBin = path.join(playgroundDir, "node_modules", "vite", "bin", "vite.js");
  const web = spawn(
    process.execPath,
    [viteBin, "preview", "--host", "127.0.0.1", "--port", String(WEB_PORT), "--strictPort"],
    {
      cwd: playgroundDir,
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  let webStderr = "";
  web.stderr.on("data", (d) => {
    webStderr += d.toString();
  });
  let serverStderr = "";
  server.stderr.on("data", (d) => {
    serverStderr += d.toString();
  });

  let browser;
  try {
    await waitForHttp(`${API_URL}/`, 20_000);
    await waitForHttp(WEB_URL, 20_000);

    browser = await launchBrowser();
    const page = await browser.newPage();
    await page.addInitScript((apiUrl) => {
      window.__VEXRS_API_URL__ = apiUrl;
    }, API_URL);

    const pageErrors = [];
    page.on("pageerror", (err) => pageErrors.push(err.message));
    page.on("console", (msg) => {
      if (msg.type() === "error") pageErrors.push(`console.error: ${msg.text()}`);
    });

    await page.goto(WEB_URL, { waitUntil: "networkidle" });

    // 0. Clean initial state (no fake alerts or fake sessions)
    const aside = page.getByLabel("Barra lateral");
    await aside.getByText("Nenhum bloqueio ativo").waitFor();
    await aside.getByText("Nenhuma sessão aberta").waitFor();

    // 1. Create a note in acme/prod via card t3 -> auto-verifies t3
    await page.getByTestId("note-title").fill("Playground Note");
    await page.getByTestId("note-body").fill("conectado ao notes-server");
    await page.getByTestId("create-note-btn").click();
    await page.getByTestId("action-status").waitFor();
    const statusText = await page.getByTestId("action-status").innerText();
    assert.match(statusText, /^created:/);
    await page.locator('[data-card="t3"]').getByText("Verificado").waitFor();

    // 2. Cross-tenant isolation via card t4 -> auto-verifies t4
    await page.getByRole("button", { name: "globex/prod", exact: true }).click();
    await page.getByText("Nenhuma nota neste tenant (globex/prod).").waitFor();
    await page.locator('[data-card="t4"]').getByText("Verificado").waitFor();
    await page.getByRole("button", { name: "acme/prod", exact: true }).click();
    await page.getByTestId("notes-list").getByText("Playground Note").waitFor();

    // 3. Inline Auth probe in card t1 -> API key denied triggers real alert in sidebar, Bearer clears it
    const t1Card = page.locator('[data-card="t1"]');
    await t1Card.getByRole("button", { name: "API Key: key_demo01" }).click();
    await t1Card.getByRole("button", { name: "Testar DeleteNote" }).click();
    await t1Card.getByText(/PermissionDenied \(7\)/).waitFor();
    await aside.getByText(/Bloqueio: PermissionDenied \(7\)/).waitFor();

    await t1Card.getByRole("button", { name: "Bearer: demo:ana:member" }).click();
    await t1Card.getByRole("button", { name: "Testar ListNotes" }).click();
    await t1Card.getByText(/ListNotes -> OK/).waitFor();
    await aside.getByText("Nenhum bloqueio ativo").waitFor();

    // 4. Example picker popup -> Docs -> back to Notes
    await page.getByRole("button", { name: "Selecionar exemplo" }).click();
    await page.getByRole("dialog", { name: "Selecionar exemplo do Playground" }).waitFor();
    await page.getByRole("button", { name: /Contrato & Invariantes/ }).click();
    await page.getByText(/service NotesService/).waitFor();
    await page.getByRole("button", { name: "Voltar ao Notes" }).click();
    await page.getByTestId("notes-list").waitFor();

    // 5. Open Terminal Logs on t3 and run decoupled example commands
    await page.locator('[data-card="t3"]').getByRole("link", { name: /Logs/ }).click();
    await page.waitForURL(/\/terminal\/t3$/);
    const termLog = page.getByRole("log", { name: "Saída do terminal" });
    await termLog.getByText(/CreateNote OK/).first().waitFor();

    const input = page.locator("#terminal-command");
    await input.fill("policy");
    await input.press("Enter");
    await termLog.getByText(/Políticas de NotesService:/).waitFor();

    await input.fill("list");
    await input.press("Enter");
    await termLog.getByText(/Playground Note/).waitFor();

    // 6. Delete note via terminal as Author Admin
    await input.fill("token demo:ana:admin");
    await input.press("Enter");
    await input.fill("delete note_1");
    await input.press("Enter");
    await termLog.getByText(/Nota 'note_1' removida com sucesso/).waitFor();

    // 7. New clean terminal session via sidebar
    await page.getByRole("button", { name: "Novo terminal" }).click();
    await page.waitForURL(/\/terminal\/s1$/);
    await termLog.getByText(/Sessão s1/).waitFor();

    assert.equal(pageErrors.length, 0, `Unexpected page errors: ${pageErrors.join("; ")}`);
    console.log("Playground refined E2E passed: clean state, auto-verified scenarios, real alerts, inline auth probe, example picker, decoupled terminal.");
  } catch (err) {
    if (webStderr) console.error("web stderr:", webStderr);
    if (serverStderr) console.error("server stderr:", serverStderr);
    throw err;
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
