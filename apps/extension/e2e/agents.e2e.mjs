// End-to-end test of ZeroPass signing in for AI agents (docs/spec/broker.md
// §7, docs/spec/extension.md §12): an agent asks through the real agent
// broker, the user approves with zp-cli, the agent opens the site in
// Chromium, and the real extension, bridge and vault daemon sign in: they
// open the page ZeroPass picks, fill in, send, and tell how it went. On a
// failure the fields are emptied first. The password must reach the site,
// and nothing an agent reads: the broker's answers and log, the audit log,
// the page after signing in. Windows only.
//
//   cargo build -p zp-nmh -p zp-vaultd -p zp-cli -p zp-keyagent -p zp-broker
//   node e2e/agents.e2e.mjs [--headed]

import { spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { createServer } from "node:http";
import { createInterface } from "node:readline";
import { setTimeout as sleep } from "node:timers/promises";

import { addLogin, bin, cli, expect, failed, finish, launchBrowser, PASSWORD, setUp, step } from "./harness.mjs";

/** Long enough for the extension to have asked, and filled if it would. */
const SETTLE_MS = 4000;
/** The secret of the one-time codes: "12345678901234567890". */
const TOTP_URI = "otpauth://totp/Local:carol?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/** The users of the test site, and their passwords. */
const USERS = {
  "alice@example.test": "alice password 7",
  "bob@example.test": "bob password 8",
  "carol@example.test": "carol password 9",
  "erin@example.test": "erin password 10",
  "heidi@example.test": "heidi password 12",
};
/** What ZeroPass keeps for a user the site knows by another password. */
const WRONG = "an old password 11";
const SECRETS = [...Object.values(USERS), WRONG];

/** The one-time code of `time` (RFC 6238, SHA-1, 30 seconds, 6 digits). */
function totp(time) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(time / 30_000)));
  const mac = createHmac("sha1", Buffer.from("12345678901234567890")).update(counter).digest();
  const offset = mac[mac.length - 1] & 0x0f;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

const html = (title, body) => `<!doctype html><title>${title}</title>${body}`;
const signInForm = (action, error = "") =>
  html(
    "Sign in",
    `${error ? `<p class="error">${error}</p>` : ""}
<form action="${action}" method="post">
  <label>E-mail <input type="email" name="email" id="email" autocomplete="username"></label>
  <label>Password <input type="password" name="password" id="password" autocomplete="current-password"></label>
  <button>Sign in</button>
</form>`,
  );
const welcome = (user) => html("Welcome", `<h1>Welcome, ${user}</h1><a href="/logout">Log out</a>`);
const codePage = (user, error = "") =>
  html(
    "Two-factor",
    `${error ? `<p>${error}</p>` : ""}<form action="/otp" method="post">
  <input type="hidden" name="email" value="${user}">
  <label>Code <input id="otp" name="code" autocomplete="one-time-code" inputmode="numeric" maxlength="6"></label>
  <button>Verify</button></form>`,
  );

const PAGES = {
  // The site's first page: no form, a link to sign in.
  "/": html("Example", `<h1>Example</h1><a href="/register">Sign up</a> <a href="/login">Log in</a>`),
  "/login": signInForm("/session"),
  // Neither a form nor a link.
  "/nolink": html("Nothing here", `<p>Nothing to see</p>`),
  "/members/sign-in": signInForm("/session"),
  // Confirm a password to delete the account: no sign-in.
  "/account/delete": html(
    "Delete your account",
    `<p>Confirm your password to delete your account.</p>
<form action="/delete" method="post"><input type="password" name="password" id="password"><button>Delete account</button></form>`,
  ),
  "/two-step": html(
    "Step 1",
    `<form action="/two-step/password" method="post"><input type="email" name="email" id="email" autocomplete="username"><button>Next</button></form>`,
  ),
  // No way to send it.
  "/nosubmit": html(
    "No button",
    `<div><input type="email" id="email" autocomplete="username"><input type="password" id="password"></div>`,
  ),
  // The user name, the password and the code in one form, sent by a link
  // that works as a button (the form's own sending does nothing).
  "/onepage": html(
    "Sign in",
    `<form id="form" action="/onepage/session" method="post" onsubmit="event.preventDefault()">
  <input type="email" name="email" id="email" autocomplete="username">
  <input type="password" name="password" id="password">
  <input name="code" id="mfa" placeholder="MFA code" maxlength="6">
  <a href="#" id="go">Sign in</a></form>
<script>document.getElementById("go").addEventListener("click", (event) => {
  event.preventDefault();
  document.getElementById("form").submit();
});</script>`,
  ),
  // A wrong password leads to a page without a form that says so.
  "/fails": signInForm("/fails/session"),
  // A form whose script keeps it, whatever is sent.
  "/stays": html(
    "Stays",
    `<form id="form"><input type="email" id="email" autocomplete="username"><input type="password" id="password"><button>Sign in</button></form>
<script>document.getElementById("form").addEventListener("submit", (event) => event.preventDefault());</script>`,
  ),
};

/** A broker as an MCP client starts it: requests in, answers out, one per line. */
class Broker {
  constructor(vault) {
    this.process = spawn(bin("zp-broker"), ["--no-app"], {
      env: { ...process.env, ZEROPASS_VAULT: vault },
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.next = 1;
    this.waiting = new Map();
    /** Everything the broker wrote, to look for secrets. */
    this.seen = "";
    this.log = "";
    createInterface({ input: this.process.stdout }).on("line", (line) => {
      this.seen += `${line}\n`;
      const message = JSON.parse(line);
      const resolve = this.waiting.get(message.id);
      this.waiting.delete(message.id);
      resolve?.(message);
    });
    this.process.stderr.on("data", (data) => (this.log += data));
  }

  ask(method, params) {
    const id = this.next++;
    const answer = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`the broker did not answer ${method}`)), 120_000);
      this.waiting.set(id, (message) => {
        clearTimeout(timer);
        resolve(message);
      });
    });
    this.process.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    return answer;
  }

  async tool(name, args) {
    const reply = await this.ask("tools/call", { name, arguments: args });
    expect(reply.result?.structuredContent, `no tool result: ${JSON.stringify(reply)}`);
    return reply.result.structuredContent;
  }

  close() {
    this.process.stdin.end();
    this.process.kill();
  }
}

const setup = setUp();
const vault = setup.vault;
let server;
/** What the site was sent: the path, the user, and whether the password was right. */
const posted = [];
let context;
let broker;
try {
  server = createServer((request, response) => {
    const send = (page, status = 200) => {
      response.writeHead(status, { "content-type": "text/html; charset=utf-8" });
      response.end(page);
    };
    if (request.method === "POST") {
      let body = "";
      request.on("data", (chunk) => (body += chunk));
      request.on("end", () => {
        const form = new URLSearchParams(body);
        const user = form.get("email") ?? "";
        const right = USERS[user] !== undefined && form.get("password") === USERS[user];
        posted.push({ path: request.url, user, right });
        switch (request.url) {
          case "/session":
            if (!right) return send(signInForm("/session", "Wrong e-mail or password"));
            return send(user.startsWith("carol") ? codePage(user) : welcome(user));
          case "/two-step/password":
            return send(
              html(
                "Step 2",
                `<form action="/session" method="post"><input type="hidden" name="email" value="${user}">
<label>Password <input type="password" name="password" id="password"></label><button>Sign in</button></form>`,
              ),
            );
          case "/onepage/session": {
            const now = Date.now();
            const code = form.get("code");
            posted.at(-1).right = right && [now - 30_000, now, now + 30_000].some((time) => totp(time) === code);
            return send(posted.at(-1).right ? welcome(user) : html("Sign in", "<h1>Login Failure</h1>"));
          }
          case "/fails/session":
            return send(right ? welcome(user) : html("Sorry", `<h1>Login Failure</h1><a href="/fails">Try again</a>`));
          case "/otp": {
            const now = Date.now();
            const code = form.get("code");
            const right = [now - 30_000, now, now + 30_000].some((time) => totp(time) === code);
            posted.at(-1).right = right;
            return send(right ? welcome(user) : codePage(user, "Wrong code"));
          }
          default:
            return send(html("Done", `<p>${request.url}</p>`));
        }
      });
      return;
    }
    const page = PAGES[(request.url ?? "").split("?")[0]];
    send(page ?? "not found", page ? 200 : 404);
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  const port = server.address().port;
  const site = `http://127.0.0.1:${port}`;
  // "localhost" is another site, on the same server; so is "plain.test",
  // which unlike those two is not a secure context (plain http).
  const elsewhere = `http://localhost:${port}`;
  const plain = `http://plain.test:${port}`;

  // Saved by the extension: the origin only; the first page has a link.
  const alice = addLogin(vault, "Example", "alice@example.test", USERS["alice@example.test"], site);
  const bob = addLogin(vault, "Two steps", "bob@example.test", USERS["bob@example.test"], `${plain}/two-step`);
  const carol = addLogin(vault, "With a code", "carol@example.test", USERS["carol@example.test"], `${site}/login`);
  cli(vault, ["add", "totp", "--login", carol], [TOTP_URI]);
  const erin = addLogin(vault, "No link", "erin@example.test", USERS["erin@example.test"], `${site}/nolink`);
  const dave = addLogin(vault, "Wrong", "alice@example.test", WRONG, `${site}/login`);
  const frank = addLogin(vault, "No button", "frank@example.test", WRONG, `${site}/nosubmit`);
  const grace = addLogin(vault, "Stays", "grace@example.test", WRONG, `${site}/stays`);
  const heidi = addLogin(vault, "One page", "heidi@example.test", USERS["heidi@example.test"], `${site}/onepage`);
  cli(vault, ["add", "totp", "--login", heidi], [TOTP_URI]);
  const ivan = addLogin(vault, "Fails", "alice@example.test", WRONG, `${site}/fails`);

  context = await launchBrowser(setup.dir, vault, ["--host-resolver-rules=MAP plain.test 127.0.0.1"]);
  const page = await context.newPage();
  broker = new Broker(vault);

  const values = () =>
    page.evaluate(() =>
      Array.from(document.querySelectorAll("input:not([type=hidden])"), (input) => input.value).filter(Boolean),
    );

  /** Asks to sign in with `login` at `url`, and approves it as the user, with zp-cli. */
  async function approved(login, url) {
    const call = broker.tool("request_login", { url, login_id: login });
    let request;
    for (let attempt = 0; attempt < 60 && !request; attempt++) {
      request = cli(vault, ["agent", "pending"])
        .split("\n")
        .find((line) => line.includes(" pending "))
        ?.split(/\s+/)[0];
      if (!request) await sleep(500);
    }
    expect(request, "the request does not wait for the user");
    // The key agent's development key store stands in for Windows Hello.
    const decided = cli(vault, ["agent", "approve", request], [PASSWORD]);
    expect(decided.includes("approved"), `not approved: ${decided}`);
    const answer = await call;
    expect(answer.state === "approved" && answer.request_id === request, `the agent got ${JSON.stringify(answer)}`);
    return request;
  }

  /** What the agent is told once ZeroPass is done. */
  async function outcome(request) {
    for (let attempt = 0; attempt < 6; attempt++) {
      const state = await broker.tool("login_status", { request_id: request });
      if (state.state !== "approved" && state.state !== "signing_in") return state;
    }
    throw new Error("ZeroPass did not finish signing in");
  }

  /** The agent asks, the user approves, the agent opens `opened`: what came of it. */
  async function signIn(login, url, opened = url) {
    const request = await approved(login, url);
    await page.goto(opened);
    return { request, state: await outcome(request) };
  }

  await step("the broker starts", async () => {
    const reply = await broker.ask("initialize", {
      protocolVersion: "2025-06-18",
      capabilities: {},
      clientInfo: { name: "e2e-agent", version: "1.0" },
    });
    expect(reply.result?.serverInfo, `no initialize result: ${JSON.stringify(reply)}`);
    broker.process.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
  });

  await step("nothing is filled in before the user approves", async () => {
    await page.goto(`${site}/login`);
    await sleep(SETTLE_MS);
    expect((await values()).length === 0, "the page was filled in without an approval");
  });

  let signedIn;
  await step("an approval starts nothing on another site; the agent can take it back", async () => {
    const request = await approved(alice, `${site}/login`);
    await page.goto(`${elsewhere}/login`);
    await sleep(SETTLE_MS);
    expect((await values()).length === 0, "another site was filled in");
    const cancelled = await broker.tool("cancel_login", { request_id: request });
    expect(cancelled.state === "cancelled", `the request is ${cancelled.state}`);
    await page.goto(`${site}/login`);
    await sleep(SETTLE_MS);
    expect((await values()).length === 0, "the page was filled in after the agent cancelled");
  });

  await step("ZeroPass opens the saved page, follows its link to sign in, and signs in", async () => {
    const before = posted.length;
    const { request, state } = await signIn(alice, `${site}/login`);
    expect(state.state === "signed_in", `the agent was told ${JSON.stringify(state)}`);
    expect(
      JSON.stringify(posted.slice(before)) ===
        JSON.stringify([{ path: "/session", user: "alice@example.test", right: true }]),
      `the site got ${JSON.stringify(posted.slice(before))}`,
    );
    expect((await page.title()) === "Welcome", `the tab shows ${await page.title()}`);
    signedIn = request;
    // Nothing offered to save what ZeroPass sent.
    await sleep(2000);
    expect(
      await page.evaluate(() => document.querySelector("zeropass-proposal") === null),
      "the extension offers to save what it filled in",
    );
    const aria = await page.locator("body").ariaSnapshot();
    expect(!SECRETS.some((secret) => aria.includes(secret)), "the password is in the page's ARIA snapshot");
  });

  await step("a two-step sign-in over plain http: the user name, then the password on the next page", async () => {
    const before = posted.length;
    const { state } = await signIn(bob, `${plain}/two-step`);
    expect(state.state === "signed_in", `the agent was told ${JSON.stringify(state)}`);
    expect(!(await page.evaluate(() => isSecureContext)), "the page is a secure context");
    const sent = posted.slice(before).map((post) => `${post.path} ${post.right}`);
    expect(
      JSON.stringify(sent) === JSON.stringify(["/two-step/password false", "/session true"]),
      `the site got ${sent}`,
    );
  });

  await step("a one-time code is filled in after the password (the user is asked again)", async () => {
    const before = posted.length;
    const { state } = await signIn(carol, `${site}/login`);
    expect(state.state === "signed_in", `the agent was told ${JSON.stringify(state)}`);
    const sent = posted.slice(before).map((post) => `${post.path} ${post.right}`);
    expect(JSON.stringify(sent) === JSON.stringify(["/session true", "/otp true"]), `the site got ${sent}`);
  });

  await step("the code a sign-in form also asks for is filled in with the password; a link sends it", async () => {
    const before = posted.length;
    const { state } = await signIn(heidi, `${site}/onepage`);
    expect(state.state === "signed_in", `the agent was told ${JSON.stringify(state)}`);
    const sent = posted.slice(before).map((post) => `${post.path} ${post.right}`);
    expect(JSON.stringify(sent) === JSON.stringify(["/onepage/session true"]), `the site got ${sent}`);
  });

  await step("a page without a form that says signing in failed: failed, not signed in", async () => {
    const before = posted.length;
    const { state } = await signIn(ivan, `${site}/fails`);
    expect(state.state === "failed" && state.failure === "rejected", `the agent was told ${JSON.stringify(state)}`);
    expect(posted.length === before + 1, `the site got ${posted.length - before} sign-ins`);
  });

  await step("without a form or a link, the page the agent named, without its query", async () => {
    const { state } = await signIn(erin, `${site}/members/sign-in?next=%2Faccount%2Fdelete`);
    expect(state.state === "signed_in", `the agent was told ${JSON.stringify(state)}`);
    expect(new URL(page.url()).pathname === "/" || (await page.title()) === "Welcome", `the tab is at ${page.url()}`);
  });

  await step("an approval opened at a page to delete the account signs in at the sign-in page", async () => {
    const before = posted.length;
    const { state } = await signIn(alice, `${site}/account/delete`);
    expect(state.state === "signed_in", `the agent was told ${JSON.stringify(state)}`);
    const sent = posted.slice(before);
    expect(!sent.some((post) => post.path === "/delete"), "the password was sent to delete the account");
    expect(sent.length === 1 && sent[0].path === "/session", `the site got ${JSON.stringify(sent)}`);
  });

  // At most ten requests an hour, counted by the vault daemon in its memory:
  // a new daemon counts anew (the bridge and the broker reach it again).
  cli(vault, ["daemon", "stop"]);
  cli(vault, ["unlock"], [PASSWORD]);

  await step("a password the site refuses: failed, the fields emptied, not tried again", async () => {
    const before = posted.length;
    const { state } = await signIn(dave, `${site}/login`);
    expect(state.state === "failed" && state.failure === "rejected", `the agent was told ${JSON.stringify(state)}`);
    expect(posted.length === before + 1, `the site got ${posted.length - before} sign-ins`);
    expect((await values()).length === 0, `the fields hold ${JSON.stringify(await values())}`);
  });

  await step("a form that cannot be sent: failed, the fields emptied", async () => {
    const { state } = await signIn(frank, `${site}/nosubmit`);
    expect(state.state === "failed" && state.failure === "not_sent", `the agent was told ${JSON.stringify(state)}`);
    expect((await values()).length === 0, `the fields hold ${JSON.stringify(await values())}`);
  });

  await step("a form that stays after it was sent: failed, the fields emptied", async () => {
    const { state } = await signIn(grace, `${site}/stays`);
    expect(state.state === "failed" && state.failure === "rejected", `the agent was told ${JSON.stringify(state)}`);
    expect((await values()).length === 0, `the fields hold ${JSON.stringify(await values())}`);
  });

  await step("nothing secret reached the agent", async () => {
    for (const secret of SECRETS) {
      expect(!broker.seen.includes(secret), "a password is in the broker's answers");
      expect(!broker.log.includes(secret), "a password is in the broker's log");
    }
    const log = cli(vault, ["agent", "log"]);
    expect(!SECRETS.some((secret) => log.includes(secret)), "a password is in the audit log");
    expect(log.includes(`${signedIn}  signed_in`), `the audit log does not tell the sign-in:\n${log}`);
    expect(log.includes("failed (rejected)") && log.includes("failed (not_sent)"), `the audit log:\n${log}`);
  });
} catch (error) {
  failed(error);
} finally {
  broker?.close();
  await context?.close().catch(() => {});
  server?.close();
  setup.close();
}
finish();
