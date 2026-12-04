// Signing in for an AI agent, in the page (docs/spec/extension.md §12,
// docs/spec/broker.md §7): the top frame of the tab ZeroPass signs in in
// tells the background what its page shows, once it settled, and does what
// it is told: fill in and send, or empty the fields. The background decides
// (./agent-run.ts); the vault daemon holds the approval and picks the pages.
//
// What is filled in is sent at once by ZeroPass, not by the agent, and is
// emptied again if signing in fails.

import { findLoginFields, inputs, isOtpField, isPasswordField, isToggle, scopeOf } from "./detect";
import { setValue } from "./fill";

/** What the top frame's page shows (docs/spec/broker.md §7.3). */
export type View = "signin" | "username" | "password" | "code" | "none";

/** What the top frame tells the background, once its page settled. */
export interface ViewReport {
  /** This document, as its content script names it. */
  page: string;
  view: View;
  /** The form ZeroPass sent is still there, 10 seconds on. */
  stuck: boolean;
  /** ZeroPass found no way to send the form it filled in (and emptied it). */
  unsent: boolean;
  /** A link to sign in that the page shows (§7.2, 2), or "". */
  link: string;
  /** The form with the password also asks for a one-time code (§7.5). */
  code: boolean;
  /** The page says that signing in failed (§7.3): its address, title, heading or an alert. */
  failed: boolean;
}

/** What the background tells the top frame to do. */
export type AgentOrder =
  | { do: "fill"; username: string; password: string; code?: string }
  | { do: "code"; code: string }
  | { do: "wait" }
  | { do: "stop" };

/** How long a page is left after it loads before it is looked at. */
export const LOAD_MS = 1000;
/** How long the page must not change before it is looked at. */
export const QUIET_MS = 500;
/** How long a page that keeps changing is waited for at most. */
export const SETTLE_MAX_MS = 5000;
/** How long a page must show nothing to sign in to before that counts. */
export const NONE_MS = 3000;
/** How long a sent form may stay before it counts as not accepted. */
export const STUCK_MS = 10_000;
/** How often the page is looked at while ZeroPass signs in. */
export const TICK_MS = 250;
/** At most one request to start every this often (watching a page). */
export const START_GAP_MS = 2000;

type Visible = (element: HTMLElement) => boolean;

/** Words of what signs in (links and buttons). */
const SIGN_IN = /sign[\s-]?in|sign[\s-]?on|log[\s-]?in|log[\s-]?on|ログイン|サインイン/i;
/** Words of links that do something else. */
const NOT_SIGN_IN = /sign[\s-]?up|register|create|log[\s-]?out|sign[\s-]?out|登録|新規|ログアウト|サインアウト/i;
/** Words of buttons that go on to the next step. */
const NEXT = /\bnext\b|\bcontinue\b|次へ|続行/i;
/** The most characters of a link's or a button's words that are read. */
const MAX_WORDS = 40;

/** The words a link or button shows, its label and title included. */
function wordsOf(element: Element): string {
  const words = [element.textContent ?? "", element.getAttribute("aria-label") ?? "", element.getAttribute("title") ?? ""];
  if (element instanceof HTMLInputElement) words.push(element.value);
  return words.join(" ").replace(/\s+/g, " ").trim();
}

/** The fields of what the page shows, and what that is. */
export interface PageFields {
  view: View;
  username: HTMLInputElement | null;
  password: HTMLInputElement | null;
  code: HTMLInputElement | null;
}

/** What the page shows (docs/spec/broker.md §7.3). */
export function pageView(document: Document, visible: Visible): PageFields {
  const forms = findLoginFields(document, visible);
  const withPassword = forms.find((fields) => fields.password && !isOtpField(fields.password));
  if (withPassword?.password) {
    return {
      view: withPassword.username ? "signin" : "password",
      username: withPassword.username,
      password: withPassword.password,
      code: codeBeside(withPassword.password, visible),
    };
  }
  const usernameOnly = forms.find((fields) => !fields.password && fields.username);
  if (usernameOnly?.username) return { view: "username", username: usernameOnly.username, password: null, code: null };
  const code = inputs(document).find(
    (input) => isOtpField(input) && !input.disabled && !input.readOnly && visible(input),
  );
  if (code) return { view: "code", username: null, password: null, code };
  return { view: "none", username: null, password: null, code: null };
}

/** Words that say signing in failed. */
const FAILED =
  /\b(?:fail|failed|failure|error|invalid|incorrect|wrong|denied|unauthori[sz]ed)\b|失敗|エラー|誤り|正しくありません|間違/i;

/**
 * Whether the page says that signing in failed (docs/spec/broker.md §7.3):
 * in its address, its title, its main heading or an alert it shows.
 */
export function saysFailed(document: Document, visible: Visible): boolean {
  let path = "";
  try {
    path = decodeURIComponent(new URL(document.URL).pathname);
  } catch {
    path = "";
  }
  // "loginFail", "login_failed", "/error/": words of the address.
  const words = [path.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/[^\p{L}\p{N}]+/gu, " "), document.title];
  for (const element of Array.from(document.querySelectorAll<HTMLElement>('h1, [role="alert"], [aria-live="assertive"]'))) {
    const text = (element.textContent ?? "").replace(/\s+/g, " ").trim();
    if (text !== "" && text.length <= 200 && visible(element)) words.push(text);
  }
  return words.some((text) => FAILED.test(text));
}

/** A one-time code field of the form of `password`, if it asks for one there too. */
function codeBeside(password: HTMLInputElement, visible: Visible): HTMLInputElement | null {
  const scope = scopeOf(password);
  const fields = scope instanceof HTMLInputElement ? [] : Array.from(scope.querySelectorAll("input"));
  return (
    fields.find((input) => input !== password && isOtpField(input) && !input.disabled && !input.readOnly && visible(input)) ??
    null
  );
}

/** The first link to sign in the page shows (docs/spec/broker.md §7.2, 2), or "". */
export function signInLink(document: Document, visible: Visible): string {
  for (const link of Array.from(document.querySelectorAll<HTMLAnchorElement>("a[href]"))) {
    const words = wordsOf(link);
    if (words === "" || words.length > MAX_WORDS) continue;
    if (!SIGN_IN.test(words) || NOT_SIGN_IN.test(words)) continue;
    if (!visible(link)) continue;
    if (!/^https?:$/.test(new URL(link.href, document.baseURI).protocol)) continue;
    return link.href;
  }
  return "";
}

/** Whether a button can be pressed by the user now. */
function pressable(button: HTMLElement, visible: Visible): boolean {
  return !(button as HTMLButtonElement).disabled && visible(button) && !isToggle(button);
}

/**
 * What sends the form of `field` (docs/spec/broker.md §7.3): its submit
 * button; else, around the field, a button that signs in or goes on.
 */
export function submitControl(field: HTMLInputElement, visible: Visible): HTMLElement | null {
  const form = field.form;
  if (form) {
    const submit = Array.from(form.elements).find(
      (element): element is HTMLElement =>
        ((element instanceof HTMLButtonElement && element.type === "submit") ||
          (element instanceof HTMLInputElement && (element.type === "submit" || element.type === "image"))) &&
        pressable(element, visible),
    );
    if (submit) return submit;
  }
  // A link that only runs the page's script, as a button does.
  const buttons =
    'button, input[type=button], input[type=submit], [role=button], a:not([href]), a[href="#"], a[href^="javascript:" i]';
  for (let scope: Node | null = scopeOf(field); scope; scope = scope.parentNode) {
    if (!(scope instanceof Element || scope instanceof Document || scope instanceof ShadowRoot)) continue;
    const found = Array.from(scope.querySelectorAll<HTMLElement>(buttons)).find((button) => {
      const words = wordsOf(button);
      return words.length <= MAX_WORDS && (SIGN_IN.test(words) || NEXT.test(words)) && pressable(button, visible);
    });
    if (found) return found;
    if (scope instanceof Document) break;
  }
  return null;
}

/** Sends the form of `field`: whether it could. */
export function send(field: HTMLInputElement, visible: Visible): boolean {
  const control = submitControl(field, visible);
  if (control) {
    control.click();
    return true;
  }
  if (field.form) {
    field.form.requestSubmit();
    return true;
  }
  return false;
}

/** Empties a field as typing would, without moving the focus. */
function empty(input: HTMLInputElement): void {
  if (input.value === "") return;
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  if (setter) setter.call(input, "");
  else input.value = "";
  input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
}

/**
 * Empties what ZeroPass filled in, and every password field and one-time
 * code field of the page (docs/spec/broker.md §7.4).
 */
export function clearFields(document: Document, filled: readonly HTMLInputElement[]): void {
  for (const field of filled) empty(field);
  for (const input of inputs(document)) {
    if (isPasswordField(input) || isOtpField(input)) empty(input);
  }
}

/** What the page needs from its frame; replaced in tests. */
export interface AgentPageFrame {
  document: Document;
  visible: Visible;
  /** This document's name, for the background. */
  page: string;
  /** Whether the background signs in in this tab, for this document. */
  running(): Promise<boolean>;
  /** Asks the background to start (`agent_start`): whether it did. */
  start(): Promise<boolean>;
  /** Tells the background what the page shows (`agent_view`). */
  report(report: ViewReport): Promise<AgentOrder>;
  now(): number;
  later(run: () => void, ms: number): void;
}

type Mode =
  /** Not known yet whether ZeroPass signs in here. */
  | "asking"
  /** Watching for a sign-in form, to start at. */
  | "watching"
  /** ZeroPass signs in here: waiting for the page to settle. */
  | "looking"
  /** Told the background; waiting for its order. */
  | "told"
  /** Sent a form; waiting for the page to change. */
  | "sent"
  /** Nothing more to do in this document. */
  | "done";

export class AgentPage {
  private mode: Mode = "asking";
  private readonly loaded: number;
  private lastChange: number;
  private looking = 0;
  private noneSince: number | null = null;
  private ticking = false;
  /** What ZeroPass filled in on this page. */
  private readonly filled: HTMLInputElement[] = [];
  /** The fields of the form sent, the view it was sent from, and when. */
  private sent: { fields: HTMLInputElement[]; view: View; at: number } | null = null;
  /** Watching: the forms asked about, and when last. */
  private readonly asked = new WeakSet<object>();
  private lastStart = Number.NEGATIVE_INFINITY;
  private checkScheduled = false;
  private again = false;
  /** The page is going to another: until then, it is not looked at. */
  private leavingUntil = Number.NEGATIVE_INFINITY;

  constructor(private readonly frame: AgentPageFrame) {
    this.loaded = frame.now();
    this.lastChange = this.loaded;
  }

  /** Whether ZeroPass signs in in this document: nothing is offered then, nor proposed. */
  get signingIn(): boolean {
    return this.mode === "looking" || this.mode === "told" || this.mode === "sent";
  }

  /** Asks whether ZeroPass signs in here, and starts watching or signing in. */
  async begin(): Promise<void> {
    let running = false;
    try {
      running = await this.frame.running();
    } catch {
      running = false;
    }
    if (this.mode !== "asking") return;
    if (running) {
      this.look();
    } else {
      this.mode = "watching";
      this.check();
    }
  }

  /** The page changed; `fields`: in a way that may bring a sign-in form. */
  changed(fields = true): void {
    this.lastChange = this.frame.now();
    if (this.mode === "watching" && fields) this.check();
  }

  /**
   * The page is about to go to another (`beforeunload`): what it shows
   * meanwhile is not what the form led to. Looked at again after a while if
   * it stays after all.
   */
  leave(): void {
    this.leavingUntil = this.frame.now() + STUCK_MS;
  }

  /** The vault daemon says ZeroPass may start here: the form that shows is asked about anew. */
  approved(): void {
    if (this.mode !== "watching") return;
    this.again = true;
    this.check();
  }

  /** The background ends signing in: empties the fields (docs/spec/broker.md §7.4). */
  clear(): void {
    clearFields(this.frame.document, this.filled);
    this.filled.length = 0;
    this.mode = "done";
  }

  // Watching.

  private check(): void {
    if (this.checkScheduled) return;
    this.checkScheduled = true;
    const now = this.frame.now();
    const wait = Math.max(QUIET_MS, this.lastStart + START_GAP_MS - now, this.loaded + LOAD_MS - now);
    this.frame.later(() => {
      this.checkScheduled = false;
      void this.startNow();
    }, wait);
  }

  private async startNow(): Promise<void> {
    if (this.mode !== "watching") return;
    const shown = pageView(this.frame.document, this.frame.visible);
    const key = shown.username ?? shown.password ?? shown.code;
    const again = this.again;
    this.again = false;
    if (!key || (this.asked.has(key) && !again)) return;
    this.asked.add(key);
    this.lastStart = this.frame.now();
    let started = false;
    try {
      started = await this.frame.start();
    } catch {
      started = false;
    }
    // ZeroPass opens its page in this tab: this one is done.
    if (started) this.mode = "done";
  }

  // Signing in.

  private look(): void {
    this.mode = "looking";
    this.looking = this.frame.now();
    this.noneSince = null;
    this.tick();
  }

  private tick(): void {
    if (this.ticking) return;
    this.ticking = true;
    this.frame.later(() => {
      this.ticking = false;
      this.step();
    }, TICK_MS);
  }

  private step(): void {
    const now = this.frame.now();
    if (this.mode === "looking") {
      const settled =
        (now - this.loaded >= LOAD_MS && now - this.lastChange >= QUIET_MS) || now - this.looking >= SETTLE_MAX_MS;
      if (!settled || now < this.leavingUntil) return this.tick();
      const { view, code } = pageView(this.frame.document, this.frame.visible);
      if (view === "none") {
        this.noneSince ??= now;
        if (now - this.noneSince < NONE_MS) return this.tick();
      } else {
        this.noneSince = null;
      }
      void this.tell(view, false, false, (view === "signin" || view === "password") && code !== null);
    } else if (this.mode === "sent" && this.sent) {
      const { fields, view, at } = this.sent;
      const shown = pageView(this.frame.document, this.frame.visible);
      const gone = fields.some((field) => !field.isConnected || !this.frame.visible(field));
      if (gone || shown.view !== view) {
        this.sent = null;
        this.lastChange = now;
        return this.look();
      }
      if (now - at >= STUCK_MS && now >= this.leavingUntil) {
        this.sent = null;
        return void this.tell(shown.view, true, false);
      }
      this.tick();
    }
  }

  private async tell(view: View, stuck: boolean, unsent: boolean, code = false): Promise<void> {
    this.mode = "told";
    const { document, visible } = this.frame;
    const link = view === "none" || view === "code" || view === "password" ? signInLink(document, visible) : "";
    const failed = view === "none" && saysFailed(document, visible);
    let order: AgentOrder;
    try {
      order = await this.frame.report({ page: this.frame.page, view, stuck, unsent, link, code, failed });
    } catch {
      order = { do: "wait" };
    }
    // Emptied meanwhile: nothing more.
    if (this.mode !== "told") return;
    switch (order.do) {
      case "fill":
        return this.fill(order.username, order.password, order.code ?? "");
      case "code":
        return this.fillCode(order.code);
      case "stop":
        this.mode = "done";
        return;
      case "wait":
        // ZeroPass opens another page in this tab.
        return;
    }
  }

  private fill(username: string, password: string, code: string): void {
    const shown = pageView(this.frame.document, this.frame.visible);
    const fields: HTMLInputElement[] = [];
    if (shown.username && username !== "") {
      setValue(shown.username, username);
      fields.push(shown.username);
    }
    if (shown.password && isPasswordField(shown.password) && password !== "") {
      setValue(shown.password, password);
      fields.push(shown.password);
    }
    // The code, where the same form asks for it.
    if (shown.code && code !== "") {
      setValue(shown.code, code);
      fields.push(shown.code);
    }
    this.filled.push(...fields);
    this.submit(fields, shown.view);
  }

  private fillCode(code: string): void {
    const shown = pageView(this.frame.document, this.frame.visible);
    const fields: HTMLInputElement[] = [];
    if (shown.code && code !== "") {
      setValue(shown.code, code);
      fields.push(shown.code);
    }
    this.filled.push(...fields);
    this.submit(fields, shown.view);
  }

  /** Sends the form just filled in, and watches what follows. */
  private submit(fields: HTMLInputElement[], view: View): void {
    const last = fields.at(-1);
    if (!last) {
      // The form went while the vault daemon answered: look again.
      return this.look();
    }
    if (!send(last, this.frame.visible)) {
      clearFields(this.frame.document, this.filled);
      this.filled.length = 0;
      return void this.tell(view, false, true);
    }
    this.mode = "sent";
    this.sent = { fields, view, at: this.frame.now() };
    this.tick();
  }
}
