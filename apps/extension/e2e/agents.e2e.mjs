// End-to-end test of the sign-ins of AI agents (docs/spec/broker.md §7,
// docs/spec/extension.md §12): an agent asks through the real agent broker,
// the user approves with zp-cli, and the real extension fills the sign-in
// page in Chromium through the real bridge and vault daemon. The password
// must reach the site when the form is sent, and nothing an agent reads:
// the broker's answers and log, the page before it is sent (its HTML, text,
// accessibility tree, and the ARIA snapshot that Playwright's browser tools
// hand to agents). Windows only.
//
//   cargo build -p zp-nmh -p zp-vaultd -p zp-cli -p zp-keyagent -p zp-broker
//   node e2e/agents.e2e.mjs [--headed]

import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { createInterface } from "node:readline";
import { setTimeout as sleep } from "node:timers/promises";

import { addLogin, bin, cli, expect, failed, finish, launchBrowser, PASSWORD, setUp, step } from "./harness.mjs";

const USER = "agent.user@example.test";
const SECRET = "agent password 7";
/** Long enough for the extension to have asked, and filled if it would. */
const SETTLE_MS = 3000;
/** What the password field shows until the form is sent (src/lib/agent.ts). */
const STAND_IN = "\u2022".repeat(12);

const LOGIN_PAGE = `<!doctype html><title>Login</title>
<form id="login" action="/done" method="post">
  <label>E-mail <input type="email" name="email" id="email" autocomplete="username"></label>
  <label>Password <input type="password" name="password" id="password"></label>
  <button>Sign in</button>
</form>
<p id="typed"></p>
<script>
  // Like a framework that keeps its own copy of what was typed.
  const seen = {};
  for (const field of document.querySelectorAll("input")) {
    field.addEventListener("input", () => {
      seen[field.name] = field.value.length;
      document.getElementById("typed").textContent = JSON.stringify(seen);
    });
  }
</script>`;

const DONE_PAGE = `<!doctype html><title>Signed in</title><p>Welcome</p>`;

// The user name first; "Next" shows the password field of the same form.
const TWO_STEP_PAGE = `<!doctype html><title>Step 1</title>
<form id="steps">
  <input type="email" id="email" autocomplete="username">
  <input type="password" id="password" name="password" hidden>
  <button id="next" type="button">Next</button>
  <button id="sign-in" hidden>Sign in</button>
</form>
<script>
  document.getElementById("next").addEventListener("click", () => {
    document.getElementById("password").hidden = false;
    document.getElementById("sign-in").hidden = false;
    document.title = "Step 2";
  });
  // A page that signs in from its script, and stays.
  document.getElementById("steps").addEventListener("submit", (event) => {
    event.preventDefault();
    window.sent = new FormData(event.target).get("password");
    document.title = "submitted";
  });
</script>`;

/** A broker as an MCP client starts it: requests in, answers out, one per line. */
class Broker {
  constructor(vault) {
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

const setup = setUp();
const vault = setup.vault;
let server;
/** What the sign-in page last sent to the site. */
let posted = null;
let context;
let broker;
try {
  server = createServer((request, response) => {
    const host = request.headers.host ?? "";
    if (request.method === "POST" && request.url === "/done") {
      let body = "";
      request.on("data", (chunk) => (body += chunk));
      request.on("end", () => {
        posted = new URLSearchParams(body);
        response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        response.end(DONE_PAGE);
      });
      return;
    }
    const pages = {
      "/login": LOGIN_PAGE,
      "/two-step": TWO_STEP_PAGE,
      // A page of another site that frames the sign-in page.
      "/framed": `<!doctype html><title>Framed</title><p>A page of another site</p>
<iframe id="frame" src="http://127.0.0.1:${port}/login" width="600" height="300"></iframe>`,
    };
    const page = pages[request.url ?? ""];
    response.writeHead(page ? 200 : 404, { "content-type": "text/html; charset=utf-8" });
    response.end(page ?? `not found on ${host}`);
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  // The server answers on 127.0.0.1 only; "localhost" (another site) reaches it too.
  var port = server.address().port;
  const site = `http://127.0.0.1:${port}`;
  const elsewhere = `http://localhost:${port}`;

  addLogin(vault, "Local", USER, SECRET, site);
  addLogin(vault, "Elsewhere", "bob", "elsewhere password", "https://elsewhere.test");

  context = await launchBrowser(setup.dir, vault);
  const page = await context.newPage();
  broker = new Broker(vault);

  const fieldValues = (frame = page) =>
    frame.evaluate(() => ({
      email: document.getElementById("email")?.value ?? "",
      password: document.getElementById("password")?.value ?? "",
    }));
  const empty = async (frame = page) => {
    await sleep(SETTLE_MS);
    const values = await fieldValues(frame);
    return values.email === "" && values.password === "";
  };
  const status = (request) => broker.result(broker.tool("login_status", { request_id: request }));

  /** Asks to sign in to the page `path`, and approves it as the user, with zp-cli. */
  async function approved(path) {
    const call = broker.tool("request_login", { url: `${site}${path}` });
    let request;
    for (let attempt = 0; attempt < 60 && !request; attempt++) {
      const listed = cli(vault, ["agent", "pending"]);
      request = listed
        .split("\n")
        .find((line) => line.includes(" pending "))
        ?.split(/\s+/)[0];
      if (!request) await sleep(500);
    }
    expect(request, "the request does not wait for the user");
    // The key agent's development key store stands in for Windows Hello.
    const decided = cli(vault, ["agent", "approve", request], [PASSWORD]);
    expect(decided.includes("approved"), `not approved: ${decided}`);
    const answer = await broker.result(call);
    expect(answer.state === "approved" && answer.request_id === request, `the agent got ${JSON.stringify(answer)}`);
    return request;
  }

  await step("the broker starts", async () => {
    const reply = await broker.answer(
      broker.ask("initialize", {
        protocolVersion: "2025-06-18",
        capabilities: {},
        clientInfo: { name: "e2e-agent", version: "1.0" },
      }),
    );
    expect(reply.result?.serverInfo, `no initialize result: ${JSON.stringify(reply)}`);
    broker.process.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
  });

  await step("nothing is filled before the user approves", async () => {
    await page.goto(`${site}/login`);
    expect(await empty(), "the page was filled without an approval");
  });

  let request;
  await step("the agent asks, and the user approves", async () => {
    request = await approved("/login");
  });

  await step("an approval fills neither another site nor its page framed by another site", async () => {
    await page.goto(`${elsewhere}/login`);
    expect(await empty(), "another site was filled");
    await page.goto(`${elsewhere}/framed`);
    const frame = page.frames().find((candidate) => candidate !== page.mainFrame());
    expect(frame, "the frame did not load");
    await frame.waitForSelector("#email");
    expect(await empty(frame), "the sign-in page was filled inside a frame of another site");
    const state = await status(request);
    expect(state.state === "approved", `the approval is ${state.state}`);
  });

  await step("the approved sign-in page gets the user name, and a stand-in for the password", async () => {
    await page.goto(`${site}/login`);
    await page.waitForFunction(
      ({ user, standIn }) =>
        document.getElementById("email").value === user && document.getElementById("password").value === standIn,
      { user: USER, standIn: STAND_IN },
      { timeout: 15_000 },
    );
    // The page saw the values arrive, as typed; nothing was submitted.
    const typed = JSON.parse((await page.locator("#typed").textContent()) || "{}");
    expect(
      typed.email === USER.length && typed.password === STAND_IN.length,
      `the page saw ${JSON.stringify(typed)}`,
    );
    expect((await page.title()) === "Login", "the form was submitted");
    const state = await status(request);
    expect(state.state === "used", `once filled, the approval is ${state.state}`);
    // Nothing offered over the form the agent goes on with.
    expect(
      await page.evaluate(() => document.querySelector("zeropass-suggestions") === null),
      "the suggestion list shows",
    );
  });

  /** Checks that no part of the page an agent reads holds the password. */
  async function nothingToRead(frame = page) {
    const html = await frame.content();
    expect(!html.includes(SECRET), "the password is in the page's HTML");
    const text = await frame.evaluate(() => document.body.innerText);
    expect(!text.includes(SECRET), "the password is in the page's text");
    // What Playwright's browser tools hand to agents as the page: it copies
    // the values of fields, password fields included.
    const aria = await frame.locator("body").ariaSnapshot();
    expect(!aria.includes(SECRET), `the password is in the page's ARIA snapshot:\n${aria}`);
    const cdp = await context.newCDPSession(page);
    try {
      const { nodes } = await cdp.send("Accessibility.getFullAXTree");
      expect(!JSON.stringify(nodes).includes(SECRET), "the password is in the accessibility tree");
    } finally {
      await cdp.detach().catch(() => {});
    }
    return aria;
  }

  await step("the password is in no part of the page an agent reads", async () => {
    const aria = await nothingToRead();
    expect(aria.includes(USER) && aria.includes(STAND_IN), `the ARIA snapshot shows neither the user name nor the stand-in:\n${aria}`);
  });

  await step("the agent signs in: the site gets the password, and nothing is offered to save", async () => {
    await page.locator("button").click();
    await page.waitForFunction(() => document.title === "Signed in", null, { timeout: 10_000 });
    expect(posted, "the site got nothing");
    expect(posted.get("email") === USER, `the site got the user name ${posted.get("email")}`);
    expect(posted.get("password") === SECRET, "the site did not get the password");
    await sleep(SETTLE_MS);
    expect(
      await page.evaluate(() => document.querySelector("zeropass-proposal") === null),
      "the extension offers to save what it filled",
    );
    await nothingToRead();
  });

  await step("a used approval fills nothing more", async () => {
    await page.goto(`${site}/login`);
    expect(await empty(), "the page was filled again");
  });

  await step("a two-step sign-in gets the user name, then the password", async () => {
    const twoStep = await approved("/two-step");
    await page.goto(`${site}/two-step`);
    await page.waitForFunction((user) => document.getElementById("email").value === user, USER, {
      timeout: 15_000,
    });
    expect((await fieldValues()).password === "", "the hidden password field was filled");
    const first = await status(twoStep);
    expect(first.state === "approved", `after the user name, the approval is ${first.state}`);
    await page.locator("#next").click();
    await page.waitForFunction((standIn) => document.getElementById("password").value === standIn, STAND_IN, {
      timeout: 15_000,
    });
    const second = await status(twoStep);
    expect(second.state === "used", `after the password, the approval is ${second.state}`);
    await nothingToRead();
    // The page signs in from its own script.
    await page.locator("#sign-in").click();
    await page.waitForFunction(() => document.title === "submitted", null, { timeout: 5000 });
    expect((await page.evaluate(() => window.sent)) === SECRET, "the page's script did not get the password");
  });

  await step("an approval the agent takes back fills nothing", async () => {
    const taken = await approved("/login");
    const cancelled = await broker.result(broker.tool("cancel_login", { request_id: taken }));
    expect(cancelled.state === "cancelled", `the request is ${cancelled.state}`);
    await page.goto(`${site}/login`);
    expect(await empty(), "the page was filled after the agent cancelled");
  });

  await step("nothing secret reached the agent", async () => {
    expect(!broker.seen.includes(SECRET), "the password is in the broker's answers");
    expect(!broker.log.includes(SECRET), "the password is in the broker's log");
    const log = cli(vault, ["agent", "log"]);
    expect(!log.includes(SECRET), "the password is in the audit log");
    expect(log.includes(`${request}  used`), `the audit log does not tell the use:\n${log}`);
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
