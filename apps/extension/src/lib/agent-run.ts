// Signing in for an AI agent, in the background (docs/spec/extension.md §12,
// docs/spec/broker.md §7): for each tab ZeroPass signs in in, what it has
// sent so far, and from that and what the page shows, what comes next. The
// vault daemon is asked for the pages to open and for what to fill in; the
// tab's top frame (./agent.ts) fills in, sends and empties.

import type { AgentOrder, View, ViewReport } from "./agent";

/** How long signing in may take (docs/spec/broker.md §5.2). */
export const RUN_MS = 3 * 60_000;
/** How long a page may take to tell what it shows, after it was opened or a form was sent. */
export const STEP_MS = 30_000;

/** Why signing in failed (docs/spec/broker.md §7.4). */
export type Failure = "no_form" | "rejected" | "needs_user" | "not_sent" | "left" | "timeout";

/** What has been sent so far. */
export type Stage = "opening" | "username" | "password" | "code";

/** What to do next. */
export type Step =
  | { next: "fill"; password: boolean; code: boolean }
  | { next: "code" }
  | { next: "open" }
  | { next: "end"; failure: Failure | null };

const end = (failure: Failure | null): Step => ({ next: "end", failure });

/** A page ZeroPass opens: a web page only, whatever the bridge says. */
function webPage(value: unknown): string {
  if (typeof value !== "string") return "";
  try {
    const url = new URL(value);
    return url.protocol === "https:" || url.protocol === "http:" ? url.href : "";
  } catch {
    return "";
  }
}

/** The next step, by what was sent and what the page shows (docs/spec/broker.md §7.3). */
export function decide(
  stage: Stage,
  report: { view: View; stuck: boolean; unsent: boolean; code?: boolean; failed?: boolean },
): Step {
  const { view, stuck, unsent } = report;
  // No form after it was sent, and the page says it failed.
  const failed = report.failed === true;
  // The form with the password asks for the code too: all of it at once.
  const code = report.code === true;
  if (unsent) return end("not_sent");
  switch (stage) {
    case "opening":
      // Only a whole sign-in form, or its first step, starts.
      if (view === "signin") return { next: "fill", password: true, code };
      if (view === "username") return { next: "fill", password: false, code: false };
      return { next: "open" };
    case "username":
      if (stuck || view === "username") return end("rejected");
      if (view === "signin" || view === "password") return { next: "fill", password: true, code };
      return end("needs_user");
    case "password":
      if (stuck) return end("rejected");
      if (view === "code") return { next: "code" };
      if (view === "none" && !failed) return end(null);
      return end("rejected");
    case "code":
      return !stuck && view === "none" && !failed ? end(null) : end("rejected");
  }
}

/** What the runs need from the background; replaced in tests. */
export interface RunWorld {
  /** Asks the bridge. */
  ask(request: Record<string, unknown>): Promise<Record<string, unknown>>;
  /** Opens `url` in the tab. */
  open(tab: number, url: string): Promise<void>;
  /** Has the tab's top frame empty its fields. */
  clear(tab: number): Promise<void>;
  /** Runs `run` after `ms`; the function returned stops that. */
  later(run: () => void, ms: number): () => void;
}

interface Run {
  request: string;
  stage: Stage;
  /** Documents of the tab that were left for a page ZeroPass opened. */
  gone: Set<string>;
  busy: boolean;
  ended: boolean;
  stopRun: () => void;
  stopStep: () => void;
}

const stop: AgentOrder = { do: "stop" };
const wait: AgentOrder = { do: "wait" };

export class AgentRuns {
  private readonly runs = new Map<number, Run>();

  constructor(private readonly world: RunWorld) {}

  /** Whether ZeroPass signs in in `tab`, and `page` is the tab's document now. */
  running(tab: number, page: string): boolean {
    const run = this.runs.get(tab);
    return run !== undefined && !run.ended && !run.gone.has(page);
  }

  /**
   * The top frame of `tab` (the document `page`, of `origin`) shows a
   * sign-in form: starts, if the vault daemon has an approved request of
   * the site, and opens its first page. Whether it started.
   */
  async start(tab: number, page: string, origin: string): Promise<boolean> {
    if (this.runs.has(tab)) return false;
    let reply: Record<string, unknown>;
    try {
      reply = await this.world.ask({ type: "agent_start", origin, top: "" });
    } catch {
      return false;
    }
    const request = typeof reply.request === "string" ? reply.request : "";
    const url = webPage(reply.url);
    if (request === "") return false;
    if (url === "") {
      await this.world.ask({ type: "agent_end", request, signed_in: false, failure: "no_form" }).catch(() => undefined);
      return false;
    }
    if (this.runs.has(tab)) {
      // Another start won the race for the tab: this one ends at once.
      await this.world.ask({ type: "agent_end", request, signed_in: false, failure: "left" }).catch(() => undefined);
      return false;
    }
    const run: Run = {
      request,
      stage: "opening",
      gone: new Set([page]),
      busy: false,
      ended: false,
      stopRun: () => undefined,
      stopStep: () => undefined,
    };
    this.runs.set(tab, run);
    run.stopRun = this.world.later(() => void this.finish(tab, run, "timeout"), RUN_MS);
    await this.open(tab, run, url);
    return true;
  }

  /** The top frame of `tab`, of `origin`, tells what its page shows: what it is to do. */
  async report(tab: number, origin: string, report: ViewReport): Promise<AgentOrder> {
    const run = this.runs.get(tab);
    if (!run || run.ended) return stop;
    if (run.gone.has(report.page) || run.busy) return wait;
    run.busy = true;
    run.stopStep();
    try {
      return await this.act(tab, run, origin, report);
    } finally {
      run.busy = false;
    }
  }

  /** The tab was closed. */
  closed(tab: number): void {
    const run = this.runs.get(tab);
    if (run) void this.finish(tab, run, "left");
  }

  private async act(tab: number, run: Run, origin: string | null, report: ViewReport): Promise<AgentOrder> {
    const step = decide(run.stage, report);
    switch (step.next) {
      case "open":
        return this.next(tab, run, report);
      case "fill": {
        const given = origin === null ? null : await this.fill(run, origin, step.password);
        if (run.ended) return stop;
        if (given && step.code) {
          // The code, after the password: Windows Hello asks the user
          // first. Without it, nothing is filled in.
          const code = await this.code(run, origin as string);
          if (run.ended) return stop;
          if (!code) {
            await this.finish(tab, run, "needs_user");
            return stop;
          }
          run.stage = "code";
          this.watch(tab, run);
          return { do: "fill", ...given, code };
        }
        if (given) {
          run.stage = step.password ? "password" : "username";
          this.watch(tab, run);
          return { do: "fill", ...given };
        }
        // Not of the login: before anything was sent, the next page;
        // after, another site's form (another identity provider).
        if (run.stage === "opening") return this.next(tab, run, report);
        await this.finish(tab, run, "needs_user");
        return stop;
      }
      case "code": {
        const code = origin === null ? null : await this.code(run, origin);
        if (run.ended) return stop;
        if (code) {
          run.stage = "code";
          this.watch(tab, run);
          return { do: "code", code };
        }
        await this.finish(tab, run, "needs_user");
        return stop;
      }
      case "end":
        await this.finish(tab, run, step.failure);
        return stop;
    }
  }

  /** What the vault daemon gives for the form: the user name, and the password if asked for. */
  private async fill(
    run: Run,
    origin: string,
    password: boolean,
  ): Promise<{ username: string; password: string } | null> {
    try {
      const reply = await this.world.ask({ type: "agent_fill", origin, top: "", password, request: run.request });
      if (reply.filled !== true) return null;
      const given = { username: String(reply.username ?? ""), password: String(reply.password ?? "") };
      // The password is given once: without it, there is nothing to send.
      if (password && given.password === "") return null;
      return given;
    } catch {
      return null;
    }
  }

  /** The one-time code of the login; Windows Hello asks the user first. */
  private async code(run: Run, origin: string): Promise<string | null> {
    try {
      const reply = await this.world.ask({ type: "agent_totp", origin, top: "", request: run.request });
      const code = String(reply.code ?? "");
      return code === "" ? null : code;
    } catch {
      return null;
    }
  }

  /** Opens the next page, if the vault daemon has one. */
  private async next(tab: number, run: Run, report: ViewReport): Promise<AgentOrder> {
    let url = "";
    try {
      const reply = await this.world.ask({ type: "agent_next", request: run.request, link: report.link });
      url = webPage(reply.url);
    } catch {
      url = "";
    }
    if (run.ended) return stop;
    if (url === "") {
      await this.finish(tab, run, "no_form");
      return stop;
    }
    run.gone.add(report.page);
    await this.open(tab, run, url);
    return wait;
  }

  private async open(tab: number, run: Run, url: string): Promise<void> {
    this.watch(tab, run);
    try {
      await this.world.open(tab, url);
    } catch {
      await this.finish(tab, run, "left");
    }
  }

  /** Waits for the tab to tell what its page shows; a page that does not is taken as showing nothing. */
  private watch(tab: number, run: Run): void {
    run.stopStep();
    run.stopStep = this.world.later(() => void this.silent(tab, run), STEP_MS);
  }

  private async silent(tab: number, run: Run): Promise<void> {
    if (run.ended || run.busy) return;
    if (run.stage !== "opening") return void (await this.finish(tab, run, "rejected"));
    run.busy = true;
    try {
      await this.act(tab, run, null, { page: "", view: "none", stuck: false, unsent: false, link: "", code: false, failed: false });
    } finally {
      run.busy = false;
    }
  }

  /**
   * Ends signing in: on a failure, the tab's fields are emptied first; then
   * the vault daemon is told.
   */
  private async finish(tab: number, run: Run, failure: Failure | null): Promise<void> {
    if (run.ended) return;
    run.ended = true;
    run.stopRun();
    run.stopStep();
    if (this.runs.get(tab) === run) this.runs.delete(tab);
    if (failure !== null && failure !== "left") await this.world.clear(tab).catch(() => undefined);
    await this.world
      .ask({ type: "agent_end", request: run.request, signed_in: failure === null, failure: failure ?? "" })
      .catch(() => undefined);
  }
}
