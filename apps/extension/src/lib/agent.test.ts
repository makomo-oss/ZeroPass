import { afterEach, beforeEach, describe, expect, it } from "vitest";

import {
  AgentPage,
  LOAD_MS,
  NONE_MS,
  QUIET_MS,
  STUCK_MS,
  clearFields,
  pageView,
  saysFailed,
  send,
  signInLink,
  submitControl,
  type AgentOrder,
  type AgentPageFrame,
  type ViewReport,
} from "./agent";

const SECRET = "hunter2-hunter2";
// Nothing is laid out here: a field is seen unless hidden.
const visible = (element: HTMLElement) => element.isConnected && !element.closest("[hidden]");
const field = (id: string) => document.getElementById(id) as HTMLInputElement;

/** Stops forms from going anywhere, and counts what was sent. */
let listening = new AbortController();
let submitted: string[] = [];

beforeEach(() => {
  listening = new AbortController();
  submitted = [];
  document.addEventListener(
    "submit",
    (event) => {
      event.preventDefault();
      submitted.push((event.target as HTMLFormElement).id);
    },
    { capture: true, signal: listening.signal },
  );
});

afterEach(() => {
  listening.abort();
  document.body.innerHTML = "";
});

describe("what a page shows", () => {
  it("tells a whole sign-in form, its steps, a code and nothing apart", () => {
    const cases: [string, string][] = [
      [`<form><input autocomplete="username"><input type="password"></form>`, "signin"],
      [`<form><input type="email" name="email"><button>Next</button></form>`, "username"],
      [`<form><input type="password" autocomplete="current-password"></form>`, "password"],
      [`<form><input autocomplete="one-time-code" maxlength="6"></form>`, "code"],
      [`<form><input type="password" autocomplete="one-time-code"></form>`, "code"],
      [`<form><input name="q" type="search"></form><p>Welcome</p>`, "none"],
      // A form for a new password only: not a sign-in.
      [`<form><input autocomplete="username"><input type="password" autocomplete="new-password"></form>`, "none"],
      [`<form hidden><input autocomplete="username"><input type="password"></form>`, "none"],
    ];
    for (const [html, view] of cases) {
      document.body.innerHTML = html;
      expect(pageView(document, visible).view, html).toBe(view);
    }
  });

  it("tells a code field in the sign-in form, and not one elsewhere", () => {
    document.body.innerHTML = `<form><input id="u" autocomplete="username"><input type="password" id="p">
      <input id="totpcode" placeholder="Enter the 6-digit MFA Code"></form>`;
    expect(pageView(document, visible)).toMatchObject({ view: "signin", code: field("totpcode") });
    document.body.innerHTML = `<form><input id="u" autocomplete="username"><input type="password" id="p"></form>
      <form><input id="c" autocomplete="one-time-code"></form>`;
    expect(pageView(document, visible)).toMatchObject({ view: "signin", code: null });
    document.body.innerHTML = `<form><input id="u" autocomplete="username"><input type="password" id="p">
      <input id="c" autocomplete="one-time-code" hidden></form>`;
    expect(pageView(document, visible).code).toBeNull();
  });

  it("tells a page that says signing in failed", () => {
    const failed = (html: string, title = "") => {
      document.body.innerHTML = html;
      document.title = title;
      return saysFailed(document, visible);
    };
    expect(failed(`<h1>Login Failure</h1>`)).toBe(true);
    expect(failed(`<div role="alert">Invalid user name or password.</div>`)).toBe(true);
    expect(failed(`<p>Welcome</p>`, "Sign-in error")).toBe(true);
    expect(failed(`<h1>ログインに失敗しました</h1>`)).toBe(true);
    expect(failed(`<h1>Welcome back</h1><p>No errors in your last build.</p>`, "Dashboard")).toBe(false);
    expect(failed(`<h1 hidden>Error</h1><h1>Products</h1>`)).toBe(false);
    expect(failed(`<div role="alert">${"Errors happen. ".repeat(20)}</div>`)).toBe(false);
    // Its address: jsdom's is "/" here; "loginFail" and the like are words.
    window.history.replaceState(null, "", "/loginFail/");
    expect(failed(`<h1>Authentication Test</h1>`)).toBe(true);
    window.history.replaceState(null, "", "/failsafe-setup/");
    expect(failed(`<h1>Set up</h1>`)).toBe(false);
    window.history.replaceState(null, "", "/");
  });

  it("finds a link to sign in, and not one that does something else", () => {
    document.body.innerHTML = `
      <a href="/register">Sign up</a>
      <a href="/logout">Log out</a>
      <a href="javascript:void(0)">Log in</a>
      <a href="/login" hidden>Log in</a>
      <a href="/about">About us, and why you should log in to see more of what we have for you here</a>
      <a href="/session/new" aria-label="Sign in to your account"><svg></svg></a>
      <a href="/signin">ログイン</a>`;
    expect(signInLink(document, visible)).toBe(new URL("/session/new", document.baseURI).href);
    document.body.innerHTML = `<a href="/register">新規登録</a><a href="/home">Home</a>`;
    expect(signInLink(document, visible)).toBe("");
  });
});

describe("sending a form", () => {
  it("presses the submit button, not one that shows the password", () => {
    document.body.innerHTML = `<form id="f">
      <input id="u" autocomplete="username"><input type="password" id="p">
      <button type="button" aria-label="Show password">👁</button>
      <button id="go">Sign in</button></form>`;
    expect(submitControl(field("p"), visible)?.id).toBe("go");
    expect(send(field("p"), visible)).toBe(true);
    expect(submitted).toEqual(["f"]);
  });

  it("presses a button that signs in or goes on, around a field outside a form", () => {
    document.body.innerHTML = `<div><div><input id="u" type="email" name="email"></div>
      <button id="help">Help</button><div role="button" id="next">Next</div></div>`;
    let pressed = "";
    field("next").addEventListener("click", () => (pressed = "next"));
    expect(send(field("u"), visible)).toBe(true);
    expect(pressed).toBe("next");
  });

  it("presses a link that works as a button, not one to another page", () => {
    document.body.innerHTML = `<form id="f"><input id="u"><input type="password" id="p">
      <a id="other" href="/login">Sign in</a><a id="go" href="#">Sign in</a></form>`;
    expect(submitControl(field("p"), visible)?.id).toBe("go");
    document.body.innerHTML = `<div><input id="u"><input type="password" id="p">
      <a id="go" href="javascript:void(0)">Log in</a></div>`;
    expect(submitControl(field("p"), visible)?.id).toBe("go");
  });

  it("sends a form without a button itself, and nothing without a form", () => {
    document.body.innerHTML = `<form id="f"><input type="password" id="p"></form>`;
    expect(send(field("p"), visible)).toBe(true);
    expect(submitted).toEqual(["f"]);
    document.body.innerHTML = `<div><input type="password" id="p"><button>Show</button></div>`;
    expect(send(field("p"), visible)).toBe(false);
  });

  it("empties what was filled in, password and code fields", () => {
    document.body.innerHTML = `<input id="u" value="alice"><input id="other" value="kept">
      <input type="password" id="p" value="${SECRET}"><input autocomplete="one-time-code" id="c" value="123456">`;
    let told = "";
    field("p").addEventListener("input", () => (told = field("p").value));
    told = "untold";
    clearFields(document, [field("u")]);
    expect([field("u").value, field("other").value, field("p").value, field("c").value]).toEqual(["", "kept", "", ""]);
    expect(told).toBe("");
  });
});

/** A top frame whose clock and timers the test moves, and whose questions it answers. */
class TestFrame implements AgentPageFrame {
  document = document;
  visible = visible;
  page = "page-1";
  time = 1_000_000;
  timers: { at: number; run: () => void }[] = [];
  isRunning = false;
  starts = 0;
  started = false;
  reports: ViewReport[] = [];
  orders: AgentOrder[] = [];

  running(): Promise<boolean> {
    return Promise.resolve(this.isRunning);
  }

  start(): Promise<boolean> {
    this.starts++;
    return Promise.resolve(this.started);
  }

  report(report: ViewReport): Promise<AgentOrder> {
    this.reports.push(report);
    return Promise.resolve(this.orders.shift() ?? { do: "wait" });
  }

  now(): number {
    return this.time;
  }

  later(run: () => void, ms: number): void {
    this.timers.push({ at: this.time + ms, run });
  }

  /** Moves the clock in small steps, running what is due, and lets answers arrive. */
  async pass(ms: number): Promise<void> {
    const until = this.time + ms;
    while (this.time < until) {
      this.time = Math.min(until, this.time + 50);
      for (;;) {
        const due = this.timers.filter((timer) => timer.at <= this.time);
        if (due.length === 0) break;
        this.timers = this.timers.filter((timer) => timer.at > this.time);
        for (const timer of due) timer.run();
        for (let turn = 0; turn < 5; turn++) await Promise.resolve();
      }
    }
    for (let turn = 0; turn < 5; turn++) await Promise.resolve();
  }
}

const SIGN_IN = `<form id="f">
  <input id="u" autocomplete="username"><input type="password" id="p">
  <button id="go">Sign in</button></form>`;

describe("a page where ZeroPass may start", () => {
  it("asks to start once for a sign-in form that shows, at least two seconds apart", async () => {
    const frame = new TestFrame();
    document.body.innerHTML = `<p>Loading</p>`;
    const agent = new AgentPage(frame);
    await agent.begin();
    await frame.pass(5000);
    expect(frame.starts).toBe(0);
    document.body.innerHTML = SIGN_IN;
    agent.changed();
    await frame.pass(QUIET_MS);
    expect(frame.starts).toBe(1);
    // The same form: not again; unless the vault daemon says it may start.
    agent.changed();
    await frame.pass(5000);
    expect(frame.starts).toBe(1);
    agent.approved();
    await frame.pass(QUIET_MS);
    expect(frame.starts).toBe(2);
    expect(agent.signingIn).toBe(false);
    // Started: ZeroPass opens its page in the tab; this one asks no more.
    frame.started = true;
    agent.approved();
    await frame.pass(2500);
    expect(frame.starts).toBe(3);
    agent.approved();
    await frame.pass(5000);
    expect(frame.starts).toBe(3);
    expect(frame.reports).toEqual([]);
  });
});

describe("a page where ZeroPass signs in", () => {
  let frame: TestFrame;
  let agent: AgentPage;

  async function begin(html: string): Promise<void> {
    document.body.innerHTML = html;
    frame = new TestFrame();
    frame.isRunning = true;
    agent = new AgentPage(frame);
    await agent.begin();
  }

  it("tells what the page shows once it settled, then fills in and sends", async () => {
    await begin(SIGN_IN);
    expect(agent.signingIn).toBe(true);
    // A page that keeps changing is waited for.
    for (let tick = 0; tick < 4; tick++) {
      await frame.pass(300);
      agent.changed(false);
    }
    expect(frame.reports).toEqual([]);
    frame.orders.push({ do: "fill", username: "alice", password: SECRET });
    await frame.pass(QUIET_MS + 100);
    expect(frame.reports).toEqual([
      { page: "page-1", view: "signin", stuck: false, unsent: false, link: "", code: false, failed: false },
    ]);
    expect([field("u").value, field("p").value]).toEqual(["alice", SECRET]);
    expect(submitted).toEqual(["f"]);

    // The site took it: the form goes; the page shows nothing to sign in to
    // for three seconds, and is told so.
    document.body.innerHTML = `<h1>Welcome</h1><a href="/logout">Log out</a>`;
    agent.changed();
    frame.orders.push({ do: "stop" });
    await frame.pass(QUIET_MS + NONE_MS - 500);
    expect(frame.reports).toHaveLength(1);
    await frame.pass(1000);
    expect(frame.reports.at(-1)).toEqual({
      page: "page-1",
      view: "none",
      stuck: false,
      unsent: false,
      link: "",
      code: false,
      failed: false,
    });
    expect(agent.signingIn).toBe(false);
  });

  it("waits for the page to load, and for a form drawn late", async () => {
    await begin(`<p>Loading</p>`);
    await frame.pass(LOAD_MS + QUIET_MS + 1000);
    document.body.innerHTML = SIGN_IN;
    agent.changed();
    await frame.pass(QUIET_MS + 100);
    expect(frame.reports.map((report) => report.view)).toEqual(["signin"]);
  });

  it("tells a link to sign in, on a page without a sign-in form", async () => {
    await begin(`<h1>Example</h1><a href="/login">Log in</a>`);
    await frame.pass(LOAD_MS + NONE_MS + 500);
    expect(frame.reports).toEqual([
      {
        page: "page-1",
        view: "none",
        stuck: false,
        unsent: false,
        link: new URL("/login", document.baseURI).href,
        code: false,
        failed: false,
      },
    ]);
  });

  it("tells a form that stays ten seconds after it was sent", async () => {
    await begin(SIGN_IN);
    frame.orders.push({ do: "fill", username: "alice", password: SECRET });
    await frame.pass(LOAD_MS + 100);
    expect(frame.reports).toHaveLength(1);
    // A page that is going to another is not judged meanwhile.
    agent.leave();
    await frame.pass(STUCK_MS - 200);
    expect(frame.reports).toHaveLength(1);
    await frame.pass(500);
    expect(frame.reports.at(-1)).toMatchObject({ view: "signin", stuck: true });
    // Told to empty the fields: they are.
    agent.clear();
    expect([field("u").value, field("p").value]).toEqual(["", ""]);
    expect(agent.signingIn).toBe(false);
  });

  it("tells the next step as soon as the form changes", async () => {
    await begin(`<form id="f"><input type="email" id="u" name="email"><button id="go">Next</button></form>`);
    // (An e-mail field takes an address: the browser checks it before the form goes.)
    frame.orders.push({ do: "fill", username: "alice@example.com", password: "" });
    await frame.pass(LOAD_MS + 100);
    expect(field("u").value).toBe("alice@example.com");
    // The password field shows in the same form.
    field("u").insertAdjacentHTML("afterend", `<input type="password" id="p">`);
    agent.changed();
    frame.orders.push({ do: "fill", username: "alice@example.com", password: SECRET });
    await frame.pass(QUIET_MS + 300);
    expect(frame.reports.map((report) => report.view)).toEqual(["username", "signin"]);
    expect(field("p").value).toBe(SECRET);
    expect(submitted).toEqual(["f", "f"]);

    // Then a one-time code.
    document.body.innerHTML = `<form id="c"><input id="code" autocomplete="one-time-code" maxlength="6"><button>Verify</button></form>`;
    agent.changed();
    frame.orders.push({ do: "code", code: "123456" });
    await frame.pass(QUIET_MS + 300);
    expect(frame.reports.at(-1)?.view).toBe("code");
    expect(field("code").value).toBe("123456");
    expect(submitted).toEqual(["f", "f", "c"]);
  });

  it("fills in the code the same form asks for, with the password", async () => {
    await begin(`<form id="f"><input id="u" autocomplete="username"><input type="password" id="p">
      <input id="c" autocomplete="one-time-code"><button>Sign in</button></form>`);
    frame.orders.push({ do: "fill", username: "alice", password: SECRET, code: "123456" });
    await frame.pass(LOAD_MS + 100);
    expect(frame.reports.at(-1)).toMatchObject({ view: "signin", code: true });
    expect([field("u").value, field("p").value, field("c").value]).toEqual(["alice", SECRET, "123456"]);
    expect(submitted).toEqual(["f"]);
  });

  it("tells a page without a form that says it failed", async () => {
    await begin(`<h1>Login Failure</h1><a href="/login">Try again</a>`);
    await frame.pass(LOAD_MS + NONE_MS + 500);
    expect(frame.reports.at(-1)).toMatchObject({ view: "none", failed: true });
  });

  it("empties a form it cannot send, and tells so", async () => {
    await begin(`<div><input id="u" autocomplete="username"><input type="password" id="p"></div>`);
    frame.orders.push({ do: "fill", username: "alice", password: SECRET });
    await frame.pass(LOAD_MS + 100);
    expect(frame.reports.at(-1)).toMatchObject({ view: "signin", unsent: true });
    expect([field("u").value, field("p").value]).toEqual(["", ""]);
  });

  it("does nothing more once emptied, whatever comes", async () => {
    await begin(SIGN_IN);
    agent.clear();
    frame.orders.push({ do: "fill", username: "alice", password: SECRET });
    await frame.pass(LOAD_MS + 5000);
    expect(field("p").value).toBe("");
    expect(frame.reports).toEqual([]);
  });
});
