import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { AGENT_ASK_MS, AgentFiller, HOLD_MS, STAND_IN, type AgentFrame } from "./agent";
import type { AgentFillAnswer } from "./protocol";

const NOTHING: AgentFillAnswer = { filled: false, username: "", password: "" };
const SECRET = "hunter2";

/** A frame whose clock and timers the test moves, and whose questions it answers. */
class TestFrame implements AgentFrame {
  document = document;
  // Nothing is laid out here: a field is seen unless hidden.
  visible = (element: HTMLElement) => !element.closest("[hidden]");
  time = 1_000_000;
  timers: { at: number; run: () => void }[] = [];
  /** Each question: whether it asked for the password. */
  questions: boolean[] = [];
  /** What the vault daemon answers. */
  answer: (password: boolean) => AgentFillAnswer = () => NOTHING;

  ask(password: boolean): Promise<AgentFillAnswer> {
    this.questions.push(password);
    return Promise.resolve(this.answer(password));
  }

  now(): number {
    return this.time;
  }

  later(run: () => void, ms: number): void {
    this.timers.push({ at: this.time + ms, run });
  }

  /** Moves the clock, running what is due, and lets answers arrive. */
  async pass(ms: number): Promise<void> {
    this.time += ms;
    for (;;) {
      const due = this.timers.filter((timer) => timer.at <= this.time);
      if (due.length === 0) break;
      this.timers = this.timers.filter((timer) => timer.at > this.time);
      for (const timer of due) timer.run();
      // Several turns: the answer, then what it starts.
      for (let turn = 0; turn < 5; turn++) await Promise.resolve();
    }
    for (let turn = 0; turn < 5; turn++) await Promise.resolve();
  }
}

const field = (id: string) => document.getElementById(id) as HTMLInputElement;

/** Ends the listeners of a test. */
let listening = new AbortController();

const approved = (username: string, secret: string) => (password: boolean) => ({
  filled: true,
  username,
  password: password ? secret : "",
});

/** What the page's own handlers see in the password field, by event. */
function pageSees(): Record<string, string> {
  const seen: Record<string, string> = {};
  for (const type of ["click", "keydown", "submit"]) {
    document.addEventListener(type, () => (seen[type] = field("p")?.value ?? ""), { signal: listening.signal });
  }
  return seen;
}

describe("filling for an AI agent", () => {
  let frame: TestFrame;
  let filler: AgentFiller;

  beforeEach(() => {
    document.body.innerHTML = `<form id="login">
      <input type="email" id="u" autocomplete="username">
      <input type="password" id="p">
      <button type="button" id="show" aria-label="Show password">👁</button>
      <button type="button" id="go">Sign in</button>
    </form>
    <form id="other"><input id="search"><button type="button" id="find">Search</button></form>`;
    frame = new TestFrame();
    filler = new AgentFiller(frame);
    listening = new AbortController();
    filler.listen(window, listening.signal);
  });

  afterEach(() => listening.abort());

  it("fills the user name and a stand-in, and the password as the form is sent", async () => {
    const seen = pageSees();
    let typed = "";
    field("p").addEventListener("input", () => (typed = field("p").value));
    frame.answer = approved("alice", SECRET);
    filler.check();
    await frame.pass(1000);
    expect(frame.questions).toEqual([true]);
    expect(field("u").value).toBe("alice");
    expect(field("p").value).toBe(STAND_IN);
    // The page was told, as if typed: its sign-in button may wait for a value.
    expect(typed).toBe(STAND_IN);
    expect(filler.standsIn(field("p"))).toBe(true);
    expect(filler.filling).toBe(false);

    // Showing the password, or another form's button, sends nothing.
    field("show").click();
    field("find").click();
    expect(field("p").value).toBe(STAND_IN);
    // The agent signs in: the page's own handler gets the password.
    field("go").click();
    expect(seen.click).toBe(SECRET);
    expect(typed).toBe(SECRET);
    expect(filler.standsIn(field("p"))).toBe(false);

    // The page keeps changing: the same form is not asked about again.
    filler.check();
    filler.check(true);
    await frame.pass(10_000);
    expect(frame.questions).toEqual([true]);
  });

  it("puts the password in when Enter or a submit event sends the form", async () => {
    const seen = pageSees();
    frame.answer = approved("alice", SECRET);
    filler.check();
    await frame.pass(1000);
    // Enter in another form's field sends nothing.
    field("search").dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    expect(field("p").value).toBe(STAND_IN);
    field("u").dispatchEvent(new KeyboardEvent("keydown", { key: "a", bubbles: true }));
    expect(field("p").value).toBe(STAND_IN);
    field("u").dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    expect(seen.keydown).toBe(SECRET);

    // Another approval; the form sent by a script.
    document.body.innerHTML = `<form id="login2"><input type="password" id="p"></form>`;
    filler.check(true);
    await frame.pass(AGENT_ASK_MS);
    expect(field("p").value).toBe(STAND_IN);
    document.getElementById("login2")?.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    expect(seen.submit).toBe(SECRET);
  });

  it("leaves what the agent typed, and forgets the password after two minutes", async () => {
    frame.answer = approved("alice", SECRET);
    filler.check();
    await frame.pass(1000);
    // The agent typed over the stand-in: what it typed is sent.
    field("p").value = "typed by the agent";
    field("go").click();
    expect(field("p").value).toBe("typed by the agent");
    expect(filler.standsIn(field("p"))).toBe(false);

    // Back to the stand-in, but too late.
    field("p").value = STAND_IN;
    await frame.pass(HOLD_MS);
    field("go").click();
    expect(field("p").value).toBe(STAND_IN);
  });

  it("finds the field again where the page drew it anew", async () => {
    const seen = pageSees();
    frame.answer = approved("alice", SECRET);
    filler.check();
    await frame.pass(1000);
    // Like a framework that renders the form again, keeping its values.
    const form = document.getElementById("login") as HTMLFormElement;
    form.innerHTML = `<input type="email" id="u" value="alice"><input type="password" id="p"><button type="button" id="go">Sign in</button>`;
    field("p").value = STAND_IN;
    field("go").click();
    expect(seen.click).toBe(SECRET);
  });

  it("keeps the stand-in short enough for the field", async () => {
    field("p").maxLength = 8;
    frame.answer = approved("alice", SECRET);
    filler.check();
    await frame.pass(1000);
    expect(field("p").value).toBe(STAND_IN.slice(0, 8));
    field("go").click();
    expect(field("p").value).toBe(SECRET);
  });

  it("asks a form again only once the approval is there, and not more than every two seconds", async () => {
    filler.check();
    await frame.pass(1000);
    expect(frame.questions).toEqual([true]);
    expect(field("p").value).toBe("");
    // The page changes: nothing new to ask.
    filler.check();
    await frame.pass(10_000);
    expect(frame.questions).toEqual([true]);

    // The page's logins say an approval is there.
    frame.answer = approved("alice", SECRET);
    filler.check(true);
    await frame.pass(300);
    expect(frame.questions).toEqual([true, true]);
    expect(field("p").value).toBe(STAND_IN);

    // Right after a question, the next waits.
    document.body.innerHTML = `<form><input type="password" id="again"></form>`;
    filler.check(true);
    await frame.pass(AGENT_ASK_MS - 1);
    expect(frame.questions).toHaveLength(2);
    await frame.pass(1);
    expect(frame.questions).toEqual([true, true, true]);
    expect(field("again").value).toBe(STAND_IN);
  });

  it("fills the user name on a first step, and the password when its field shows", async () => {
    document.body.innerHTML = `<form id="steps">
      <input type="email" id="u" autocomplete="username">
      <input type="password" id="p" hidden>
      <button type="button" id="go">Sign in</button>
    </form>`;
    const seen = pageSees();
    frame.answer = approved("alice", SECRET);
    filler.check();
    await frame.pass(1000);
    expect(frame.questions).toEqual([false]);
    expect(field("u").value).toBe("alice");
    expect(field("p").value).toBe("");

    // Next: the password field shows in the same form.
    field("p").hidden = false;
    filler.check();
    await frame.pass(AGENT_ASK_MS);
    expect(frame.questions).toEqual([false, true]);
    expect(field("p").value).toBe(STAND_IN);
    field("go").click();
    expect(seen.click).toBe(SECRET);
  });

  it("asks nothing where there is no login form", async () => {
    document.body.innerHTML = `<form><input type="search" name="q"><input type="text" name="comment"></form>`;
    filler.check(true);
    await frame.pass(10_000);
    expect(frame.questions).toEqual([]);
  });

  it("fills nothing into a form that went away while ZeroPass answered", async () => {
    let answer: (value: AgentFillAnswer) => void = () => undefined;
    frame.ask = (password) => {
      frame.questions.push(password);
      return new Promise((resolve) => (answer = resolve));
    };
    filler.check();
    await frame.pass(1000);
    expect(frame.questions).toEqual([true]);
    // Replaced by another form, of a text field where the password was.
    document.body.innerHTML = `<form><input type="email" id="u2" autocomplete="username"><input type="text" id="t"></form>`;
    filler.check();
    answer({ filled: true, username: "alice", password: SECRET });
    await frame.pass(0);
    expect(field("u2").value).toBe("");
    expect(field("t").value).toBe("");
    // The change while it asked is looked at afterwards.
    await frame.pass(AGENT_ASK_MS);
    expect(frame.questions).toEqual([true, false]);
  });

  it("puts a password only into a password field", async () => {
    document.body.innerHTML = `<form><input type="email" id="u" autocomplete="username"><button>Next</button></form>`;
    // An answer with a password, where the form has none, fills the user name only.
    frame.answer = () => ({ filled: true, username: "alice", password: SECRET });
    filler.check();
    await frame.pass(1000);
    expect(field("u").value).toBe("alice");
    document.querySelector("button")?.click();
    for (const input of Array.from(document.querySelectorAll("input"))) {
      expect(input.value).not.toContain(SECRET);
    }
  });
});
