import { describe, expect, it } from "vitest";

import type { ViewReport } from "./agent";
import { AgentRuns, RUN_MS, STEP_MS, decide, type RunWorld, type Stage } from "./agent-run";

const SECRET = "hunter2-hunter2";
const TAB = 7;
const ORIGIN = "https://example.com";

describe("the next step", () => {
  const step = (stage: Stage, view: ViewReport["view"], stuck = false) =>
    decide(stage, { view, stuck, unsent: false });

  it("follows the table of docs/spec/broker.md §7.3", () => {
    expect(step("opening", "signin")).toEqual({ next: "fill", password: true, code: false });
    expect(step("opening", "username")).toEqual({ next: "fill", password: false, code: false });
    for (const view of ["password", "code", "none"] as const) expect(step("opening", view)).toEqual({ next: "open" });

    for (const view of ["signin", "password"] as const) {
      expect(step("username", view)).toEqual({ next: "fill", password: true, code: false });
    }
    expect(step("username", "username")).toEqual({ next: "end", failure: "rejected" });
    expect(step("username", "signin", true)).toEqual({ next: "end", failure: "rejected" });
    for (const view of ["code", "none"] as const) {
      expect(step("username", view)).toEqual({ next: "end", failure: "needs_user" });
    }

    for (const view of ["signin", "username", "password"] as const) {
      expect(step("password", view)).toEqual({ next: "end", failure: "rejected" });
    }
    expect(step("password", "code")).toEqual({ next: "code" });
    expect(step("password", "none")).toEqual({ next: "end", failure: null });
    expect(step("password", "none", true)).toEqual({ next: "end", failure: "rejected" });

    expect(step("code", "none")).toEqual({ next: "end", failure: null });
    for (const view of ["signin", "username", "password", "code"] as const) {
      expect(step("code", view)).toEqual({ next: "end", failure: "rejected" });
    }
    expect(decide("password", { view: "signin", stuck: false, unsent: true })).toEqual({
      next: "end",
      failure: "not_sent",
    });
  });

  it("fills in the code with the password where the same form asks for it (§7.5)", () => {
    const withCode = { stuck: false, unsent: false, code: true };
    expect(decide("opening", { view: "signin", ...withCode })).toEqual({ next: "fill", password: true, code: true });
    expect(decide("username", { view: "password", ...withCode })).toEqual({ next: "fill", password: true, code: true });
    // Not on the first step of two.
    expect(decide("opening", { view: "username", ...withCode })).toEqual({ next: "fill", password: false, code: false });
  });

  it("takes a page without a form that says it failed as not signed in", () => {
    const failed = { stuck: false, unsent: false, failed: true };
    expect(decide("password", { view: "none", ...failed })).toEqual({ next: "end", failure: "rejected" });
    expect(decide("code", { view: "none", ...failed })).toEqual({ next: "end", failure: "rejected" });
  });
});

/** The bridge, the tab and the clock of a test. */
class TestWorld implements RunWorld {
  time = 0;
  timers: { at: number; run: () => void; stopped: boolean }[] = [];
  /** Everything that happened, in order. */
  events: string[] = [];
  asked: Record<string, unknown>[] = [];
  answers: Record<
    string,
    (request: Record<string, unknown>) => Record<string, unknown> | Promise<Record<string, unknown>>
  > = {
    agent_start: () => ({ request: "ab", url: `${ORIGIN}/` }),
    agent_next: () => ({}),
    agent_fill: (request) => ({ filled: true, username: "alice", password: request.password ? SECRET : "" }),
    agent_totp: () => ({ code: "123456" }),
    agent_end: () => ({}),
  };

  ask(request: Record<string, unknown>): Promise<Record<string, unknown>> {
    this.asked.push(request);
    this.events.push(String(request.type));
    const answer = this.answers[String(request.type)];
    if (!answer) return Promise.reject({ code: "Internal", message: "not here" });
    try {
      return Promise.resolve(answer(request));
    } catch (error) {
      return Promise.reject(error);
    }
  }

  open(tab: number, url: string): Promise<void> {
    this.events.push(`open ${tab} ${url}`);
    return Promise.resolve();
  }

  clear(tab: number): Promise<void> {
    this.events.push(`clear ${tab}`);
    return Promise.resolve();
  }

  later(run: () => void, ms: number): () => void {
    const timer = { at: this.time + ms, run, stopped: false };
    this.timers.push(timer);
    return () => (timer.stopped = true);
  }

  async pass(ms: number): Promise<void> {
    this.time += ms;
    const due = this.timers.filter((timer) => timer.at <= this.time && !timer.stopped);
    this.timers = this.timers.filter((timer) => timer.at > this.time && !timer.stopped);
    for (const timer of due) timer.run();
    for (let turn = 0; turn < 10; turn++) await Promise.resolve();
  }

  /** What `agent_end` said. */
  ended(): Record<string, unknown> | undefined {
    return this.asked.find((request) => request.type === "agent_end");
  }
}

const report = (page: string, view: ViewReport["view"], more: Partial<ViewReport> = {}): ViewReport => ({
  page,
  view,
  stuck: false,
  unsent: false,
  link: "",
  code: false,
  failed: false,
  ...more,
});

async function started(world: TestWorld): Promise<AgentRuns> {
  const runs = new AgentRuns(world);
  expect(await runs.start(TAB, "first", ORIGIN)).toBe(true);
  return runs;
}

describe("signing in in a tab", () => {
  it("opens the first page, fills in, sends, and tells the vault daemon it signed in", async () => {
    const world = new TestWorld();
    const runs = await started(world);
    expect(world.asked[0]).toEqual({ type: "agent_start", origin: ORIGIN, top: "" });
    expect(world.events).toEqual(["agent_start", `open ${TAB} ${ORIGIN}/`]);
    // The page that asked is left; the one opened takes part.
    expect(runs.running(TAB, "first")).toBe(false);
    expect(runs.running(TAB, "second")).toBe(true);
    expect(await runs.report(TAB, ORIGIN, report("first", "signin"))).toEqual({ do: "wait" });
    // Once a tab: another start in it does nothing.
    expect(await runs.start(TAB, "second", ORIGIN)).toBe(false);

    expect(await runs.report(TAB, ORIGIN, report("second", "signin"))).toEqual({
      do: "fill",
      username: "alice",
      password: SECRET,
    });
    expect(world.asked.at(-1)).toEqual({ type: "agent_fill", origin: ORIGIN, top: "", password: true, request: "ab" });
    expect(await runs.report(TAB, ORIGIN, report("third", "none"))).toEqual({ do: "stop" });
    expect(world.ended()).toEqual({ type: "agent_end", request: "ab", signed_in: true, failure: "" });
    expect(world.events).not.toContain(`clear ${TAB}`);
    expect(runs.running(TAB, "third")).toBe(false);
    expect(await runs.report(TAB, ORIGIN, report("third", "signin"))).toEqual({ do: "stop" });
  });

  it("does not start without an approved request, nor at a page that is not a web page", async () => {
    const world = new TestWorld();
    world.answers.agent_start = () => ({});
    const runs = new AgentRuns(world);
    expect(await runs.start(TAB, "first", ORIGIN)).toBe(false);
    expect(runs.running(TAB, "first")).toBe(false);
    world.answers.agent_start = () => ({ request: "ab", url: "javascript:alert(1)" });
    expect(await runs.start(TAB, "first", ORIGIN)).toBe(false);
    expect(world.ended()).toMatchObject({ signed_in: false, failure: "no_form" });
    expect(world.events.filter((event) => event.startsWith("open"))).toEqual([]);
  });

  it("goes through the pages the vault daemon gives, with the link the page shows", async () => {
    const world = new TestWorld();
    const pages = [`${ORIGIN}/signin`];
    world.answers.agent_next = () => {
      const url = pages.shift();
      return url ? { request: "ab", url } : {};
    };
    const runs = await started(world);
    // A password or code page is no place to start.
    expect(await runs.report(TAB, ORIGIN, report("second", "password", { link: `${ORIGIN}/signin` }))).toEqual({
      do: "wait",
    });
    expect(world.asked.at(-1)).toEqual({ type: "agent_next", request: "ab", link: `${ORIGIN}/signin` });
    expect(world.events.at(-1)).toBe(`open ${TAB} ${ORIGIN}/signin`);
    expect(await runs.report(TAB, ORIGIN, report("second", "none"))).toEqual({ do: "wait" });
    // No more: no form.
    expect(await runs.report(TAB, ORIGIN, report("third", "none"))).toEqual({ do: "stop" });
    expect(world.ended()).toMatchObject({ signed_in: false, failure: "no_form" });
  });

  it("moves on from a form the login does not belong to, until something was sent", async () => {
    const world = new TestWorld();
    world.answers.agent_fill = () => ({ filled: false });
    world.answers.agent_next = () => ({ request: "ab", url: `${ORIGIN}/login` });
    const runs = await started(world);
    expect(await runs.report(TAB, ORIGIN, report("second", "signin"))).toEqual({ do: "wait" });
    expect(world.events.at(-1)).toBe(`open ${TAB} ${ORIGIN}/login`);
  });

  it("signs in in two steps and with a one-time code", async () => {
    const world = new TestWorld();
    const runs = await started(world);
    expect(await runs.report(TAB, ORIGIN, report("second", "username"))).toEqual({
      do: "fill",
      username: "alice",
      password: "",
    });
    expect(await runs.report(TAB, ORIGIN, report("second", "password"))).toEqual({
      do: "fill",
      username: "alice",
      password: SECRET,
    });
    expect(await runs.report(TAB, ORIGIN, report("third", "code"))).toEqual({ do: "code", code: "123456" });
    expect(world.asked.at(-1)).toEqual({ type: "agent_totp", origin: ORIGIN, top: "", request: "ab" });
    expect(await runs.report(TAB, ORIGIN, report("fourth", "none"))).toEqual({ do: "stop" });
    expect(world.ended()).toMatchObject({ signed_in: true });
  });

  it("fills in the password and the code at once where one form asks for both", async () => {
    const world = new TestWorld();
    const runs = await started(world);
    expect(await runs.report(TAB, ORIGIN, report("second", "signin", { code: true }))).toEqual({
      do: "fill",
      username: "alice",
      password: SECRET,
      code: "123456",
    });
    // The password first; then Windows Hello, for the code.
    expect(world.events.slice(-2)).toEqual(["agent_fill", "agent_totp"]);
    expect(await runs.report(TAB, ORIGIN, report("third", "none"))).toEqual({ do: "stop" });
    expect(world.ended()).toMatchObject({ signed_in: true });

    // Without the code (the user closed Windows Hello), nothing is filled in.
    const other = new TestWorld();
    other.answers.agent_totp = () => {
      throw { code: "UserCancelled", message: "cancelled" };
    };
    const second = await started(other);
    expect(await second.report(TAB, ORIGIN, report("second", "signin", { code: true }))).toEqual({ do: "stop" });
    expect(other.events.slice(-2)).toEqual([`clear ${TAB}`, "agent_end"]);
    expect(other.ended()).toMatchObject({ signed_in: false, failure: "needs_user" });
  });

  it("does not count a page that says it failed as signed in", async () => {
    const world = new TestWorld();
    const runs = await started(world);
    await runs.report(TAB, ORIGIN, report("second", "signin"));
    expect(await runs.report(TAB, ORIGIN, report("third", "none", { failed: true }))).toEqual({ do: "stop" });
    expect(world.events.slice(-2)).toEqual([`clear ${TAB}`, "agent_end"]);
    expect(world.ended()).toMatchObject({ signed_in: false, failure: "rejected" });
  });

  it("empties the fields before it tells a failure", async () => {
    const failures: [string, () => Promise<unknown>, TestWorld][] = [];
    // The site did not take the password.
    {
      const world = new TestWorld();
      const runs = await started(world);
      await runs.report(TAB, ORIGIN, report("second", "signin"));
      failures.push(["rejected", () => runs.report(TAB, ORIGIN, report("second", "signin", { stuck: true })), world]);
    }
    // No one-time code (none saved, or the user closed Windows Hello).
    {
      const world = new TestWorld();
      world.answers.agent_totp = () => {
        throw { code: "UserCancelled", message: "cancelled" };
      };
      const runs = await started(world);
      await runs.report(TAB, ORIGIN, report("second", "signin"));
      failures.push(["needs_user", () => runs.report(TAB, ORIGIN, report("third", "code")), world]);
    }
    // Another site's form after the user name (another identity provider).
    {
      const world = new TestWorld();
      const runs = await started(world);
      await runs.report(TAB, ORIGIN, report("second", "username"));
      world.answers.agent_fill = () => ({ filled: false });
      failures.push(["needs_user", () => runs.report(TAB, "https://id.example.net", report("third", "signin")), world]);
    }
    // A form that could not be sent.
    {
      const world = new TestWorld();
      const runs = await started(world);
      failures.push(["not_sent", () => runs.report(TAB, ORIGIN, report("second", "signin", { unsent: true })), world]);
    }
    for (const [failure, fail, world] of failures) {
      expect(await fail()).toEqual({ do: "stop" });
      expect(world.events.slice(-2)).toEqual([`clear ${TAB}`, "agent_end"]);
      expect(world.ended()).toEqual({ type: "agent_end", request: "ab", signed_in: false, failure });
    }
  });

  it("ends after three minutes, when the tab is closed, or when a page does not tell", async () => {
    // Windows Hello still asks the user for the code.
    let world = new TestWorld();
    let answer: (reply: Record<string, unknown>) => void = () => undefined;
    world.answers.agent_totp = () => new Promise((resolve) => (answer = resolve));
    let runs = await started(world);
    await runs.report(TAB, ORIGIN, report("second", "username"));
    await world.pass(STEP_MS - 1);
    await runs.report(TAB, ORIGIN, report("second", "password"));
    const asking = runs.report(TAB, ORIGIN, report("third", "code"));
    await world.pass(STEP_MS);
    expect(world.ended()).toBeUndefined();
    await world.pass(RUN_MS - 2 * STEP_MS + 1);
    expect(world.ended()).toMatchObject({ signed_in: false, failure: "timeout" });
    expect(world.events.slice(-2)).toEqual([`clear ${TAB}`, "agent_end"]);
    // The code that comes after is not filled in.
    answer({ code: "123456" });
    expect(await asking).toEqual({ do: "stop" });
    expect(await runs.report(TAB, ORIGIN, report("fourth", "none"))).toEqual({ do: "stop" });

    world = new TestWorld();
    runs = await started(world);
    runs.closed(TAB);
    await world.pass(0);
    expect(world.ended()).toMatchObject({ signed_in: false, failure: "left" });
    expect(world.events).not.toContain(`clear ${TAB}`);

    // A page opened that never tells: the next one; after a form was sent,
    // taken as not accepted.
    world = new TestWorld();
    world.answers.agent_next = () => ({});
    runs = await started(world);
    await world.pass(STEP_MS);
    expect(world.ended()).toMatchObject({ failure: "no_form" });
    world = new TestWorld();
    runs = await started(world);
    await runs.report(TAB, ORIGIN, report("second", "signin"));
    await world.pass(STEP_MS);
    expect(world.ended()).toMatchObject({ failure: "rejected" });
  });

  it("gives the password once: without it there is nothing to send", async () => {
    const world = new TestWorld();
    const runs = await started(world);
    await runs.report(TAB, ORIGIN, report("second", "username"));
    world.answers.agent_fill = () => ({ filled: true, username: "alice" });
    expect(await runs.report(TAB, ORIGIN, report("second", "password"))).toEqual({ do: "stop" });
    expect(world.ended()).toMatchObject({ failure: "needs_user" });
  });
});
