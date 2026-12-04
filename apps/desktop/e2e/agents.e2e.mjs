// End-to-end test of the approval screen (docs/spec/broker.md §6.2): an AI
// agent asks through the real agent broker (target/<profile>/zp-broker) to
// sign in, and the user answers in the real desktop application. Windows
// only (WebView2).
//
//   cd apps/desktop && npm run build && cargo build -p zeropass-desktop -p zp-vaultd -p zp-keyagent -p zp-syncd -p zp-cli -p zp-broker
//   node e2e/agents.e2e.mjs [--release]
//
// The vault is a new file in a temporary directory, protected by the
// development-only software key store: the check of the user that Windows
// Hello makes is made with it, without a prompt.

import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as sleep } from "node:timers/promises";

import { bin, expect, failed, finish, launch, shot as picture, step } from "./harness.mjs";

const PASSWORD = "correct horse battery staple";
const GITHUB_PASSWORD = "github-secret-passphrase";
const TITLE = "Sign-in request from an AI agent";
/** After a request ends unapproved, the next is refused for 60 seconds. */
const COOL_DOWN_MS = 60_000;

const dir = mkdtempSync(join(tmpdir(), "zeropass-e2e-agents-"));
const vault = join(dir, "agents.zpvault");

/** The environment without ZEROPASS_VAULT: the vault is named on the command line. */
function withoutVault() {
  const env = { ...process.env };
  delete env.ZEROPASS_VAULT;
  return env;
}

/** Runs zp-cli on the test vault, `input` given line by line. */
function cli(args, input = []) {
  const result = spawnSync(bin("zp-cli"), ["--vault", vault, "--insecure-software-keystore", ...args], {
    input: input.map((line) => `${line}\n`).join(""),
    env: withoutVault(),
    encoding: "utf8",
  });
  if (result.status !== 0) {
    throw new Error(`zp-cli ${args.join(" ")}: ${result.stdout}${result.stderr}`);
  }
  return result.stdout;
}

/** The agent broker, started and spoken to as an AI agent's client does. */
class Broker {
  constructor() {
    this.process = spawn(bin("zp-broker"), ["--no-app"], {
      env: { ...process.env, ZEROPASS_VAULT: vault },
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.next = 1;
    this.answers = new Map();
    this.waiting = new Map();
    /** Everything the broker wrote, to look for secrets. */
    this.seen = "";
    this.log = "";
    createInterface({ input: this.process.stdout }).on("line", (line) => {
      this.seen += `${line}\n`;
      const message = JSON.parse(line);
      if (message.id === undefined) return;
      const resolve = this.waiting.get(message.id);
      if (resolve) {
        this.waiting.delete(message.id);
        resolve(message);
      } else {
        this.answers.set(message.id, message);
      }
    });
    this.process.stderr.on("data", (data) => (this.log += data));
  }

  /** Sends a request; its answer comes later (`answer`). */
  ask(method, params) {
    const id = this.next++;
    this.process.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    return id;
  }

  answer(id, ms = 90_000) {
    if (this.answers.has(id)) {
      const message = this.answers.get(id);
      this.answers.delete(id);
      return Promise.resolve(message);
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`the broker did not answer request ${id}`)), ms);
      this.waiting.set(id, (message) => {
        clearTimeout(timer);
        resolve(message);
      });
    });
  }

  call(method, params) {
    return this.answer(this.ask(method, params));
  }

  /** Starts a tool call; `result` reads its outcome. */
  tool(name, args) {
    return this.ask("tools/call", { name, arguments: args });
  }

  async result(id) {
    const reply = await this.answer(id);
    const result = reply.result;
    expect(result && result.structuredContent, `no tool result: ${JSON.stringify(reply)}`);
    return result.structuredContent;
  }

  close() {
    this.process.stdin.end();
    this.process.kill();
  }
}

/** The identifier of the one request that waits, as `zp-cli agent pending` lists it. */
function waitingRequest() {
  const listed = cli(["agent", "pending"]);
  const line = listed.split("\n").find((text) => text.includes(" pending "));
  expect(line, `no request waits:\n${listed}`);
  return line.split(/\s+/)[0];
}

let app;
let broker;
try {
  await step("a vault with a login is made", async () => {
    cli(["init"], [PASSWORD, PASSWORD]);
    // A new daemon: adding the login asks for the master password.
    cli(["daemon", "stop"]);
    cli(
      ["add", "login", "--title", "GitHub", "--username", "alice", "--url", "https://github.com/login"],
      [PASSWORD, GITHUB_PASSWORD],
    );
    cli(["daemon", "stop"]);
  });

  app = await launch(vault, join(dir, "webview"));
  const { page, button } = app;
  const shot = (name) => picture(page, name);
  const dialog = page.getByRole("dialog", { name: TITLE });

  await step("the vault is unlocked in the application", async () => {
    await page.getByLabel("Master password").fill(PASSWORD);
    await button("Unlock").click();
    await page.getByRole("button", { name: /^Logins/ }).waitFor();
  });

  broker = new Broker();
  await step("the agent's client starts the broker", async () => {
    const reply = await broker.call("initialize", {
      protocolVersion: "2025-11-25",
      capabilities: {},
      clientInfo: { name: "e2e-agent", version: "1.0" },
    });
    expect(reply.result?.serverInfo?.name === "zeropass", JSON.stringify(reply));
  });

  let approved;
  await step("a request opens the approval screen, with Deny as the default", async () => {
    approved = broker.tool("request_login", { url: "https://github.com/login" });
    await dialog.waitFor();
    const text = await dialog.innerText();
    for (const expected of [
      "An AI agent asks to sign in to this site as you.",
      "https://github.com",
      "GitHub · alice",
      "e2e-agent 1.0",
      "(the name it gives itself; ZeroPass cannot check it)",
      "The AI is not given the password.",
      "Approve only if you asked an AI agent to sign in just now.",
    ]) {
      expect(text.includes(expected), `the approval screen lacks ${JSON.stringify(expected)}:\n${text}`);
    }
    expect(/Expires in\s+[12]:\d\d/.test(text), `no time left:\n${text}`);
    expect(!text.includes("does not use HTTPS"), text);
    const focused = await page.evaluate(() => document.activeElement?.textContent?.trim());
    expect(focused === "Deny", `the focus is on ${JSON.stringify(focused)}`);
    await shot("agent-approval");
  });

  let requestId;
  await step("approving with Windows Hello tells the agent, without the password", async () => {
    await dialog.getByRole("button", { name: "Approve with Windows Hello" }).click();
    await dialog.getByText("Approved. When the AI opens this site in its browser").waitFor();
    const state = await broker.result(approved);
    expect(state.state === "approved", JSON.stringify(state));
    expect(state.expires_in_seconds > 100, JSON.stringify(state));
    requestId = state.request_id;
    const html = await page.content();
    expect(!html.includes(GITHUB_PASSWORD), "the password is in the page");
    await dialog.getByRole("button", { name: "Close" }).click();
    await dialog.waitFor({ state: "detached" });
  });

  await step("an approved request is not asked about again", async () => {
    await sleep(2500);
    expect((await dialog.count()) === 0, "the approval screen opened again");
  });

  await step("the AI sign-ins screen shows the approval, and revoking it ends it at once", async () => {
    await page.getByRole("button", { name: /^AI sign-ins/ }).click();
    const record = page.locator(`[data-testid=agent-record][data-request="${requestId}"]`);
    await record.waitFor();
    const text = await record.innerText();
    for (const expected of ["https://github.com", "GitHub · alice", "e2e-agent 1.0", "Approved here, not started yet"]) {
      expect(text.includes(expected), `the record lacks ${JSON.stringify(expected)}:
${text}`);
    }
    await shot("agent-log");
    await record.getByRole("button", { name: "Revoke" }).click();
    await record.getByText("Revoked", { exact: true }).waitFor();
    await page.getByText("Revoked.", { exact: true }).waitFor();
    expect((await record.getByRole("button", { name: "Revoke" }).count()) === 0, "a revoked request can be revoked");
    expect(await page.getByTestId("revoke-all").isDisabled(), "Revoke all is offered with nothing open");
    const state = await broker.result(broker.tool("login_status", { request_id: requestId }));
    expect(state.state === "revoked", JSON.stringify(state));
    expect(!(await page.content()).includes(GITHUB_PASSWORD), "the password is in the page");
  });

  await step("a request the agent takes back closes the screen with the reason", async () => {
    const asked = broker.tool("request_login", { url: "https://github.com/login" });
    await dialog.waitFor();
    const cancelled = await broker.result(broker.tool("cancel_login", { request_id: waitingRequest() }));
    expect(cancelled.state === "cancelled", JSON.stringify(cancelled));
    await dialog.getByText("The AI agent cancelled the request.").waitFor();
    const state = await broker.result(asked);
    expect(state.state === "cancelled", JSON.stringify(state));
    await dialog.waitFor({ state: "detached", timeout: 10_000 });
  });

  await step("Escape denies", async () => {
    // A request that ended unapproved holds off the next one.
    const until = Date.now() + COOL_DOWN_MS + 30_000;
    let asked;
    for (;;) {
      asked = broker.tool("request_login", { url: "https://github.com/login" });
      const shown = await dialog
        .waitFor({ timeout: 5_000 })
        .then(() => true)
        .catch(() => false);
      if (shown) break;
      const refused = await broker.answer(asked);
      expect(Date.now() < until, `the request is still refused: ${JSON.stringify(refused)}`);
      await sleep(5_000);
    }
    await page.keyboard.press("Escape");
    await dialog.getByText("Denied.").waitFor();
    const state = await broker.result(asked);
    expect(state.state === "denied", JSON.stringify(state));
  });

  await step("no secret reached the agent or the broker's log", async () => {
    for (const secret of [PASSWORD, GITHUB_PASSWORD]) {
      expect(!broker.seen.includes(secret), "a secret is in the broker's answers");
      expect(!broker.log.includes(secret), "a secret is in the broker's log");
    }
    const log = cli(["agent", "log"]);
    for (const expected of [" denied ", " cancelled ", " revoked "]) {
      expect(log.includes(expected), `the audit log lacks ${expected.trim()}:\n${log}`);
    }
  });

  await step("the page reported no errors (CSP or otherwise)", async () => {
    expect(app.problems.length === 0, app.problems.join("\n"));
  });
} catch (error) {
  failed(error);
} finally {
  broker?.close();
  await app?.close();
  spawnSync(bin("zp-cli"), ["--vault", vault, "daemon", "stop"], { stdio: "ignore" });
  await sleep(500);
  // The webview may hold its profile for a few seconds after it ends.
  for (let attempt = 0; ; attempt += 1) {
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
      break;
    } catch (error) {
      if (attempt >= 5) {
        console.log(`could not remove ${dir}: ${error.code}`);
        break;
      }
      await sleep(2000);
    }
  }
}
finish();
