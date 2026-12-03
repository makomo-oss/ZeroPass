// Filling the login an AI agent's sign-in request was approved for
// (docs/spec/extension.md §12, docs/spec/broker.md §7). The vault daemon
// holds the approval; a frame only asks, when a login form shows, and fills
// what it is given. The form is not submitted: the agent does that.
//
// The password field gets a stand-in, and the password goes in only as the
// form is sent: browser tools of AI agents copy the values of fields into
// the page snapshots they hand the agent (Playwright's ARIA snapshot does),
// and an agent reads the page before it submits.

import { findLoginFields, isPasswordField, isToggle, scopeOf, type LoginFields } from "./detect";
import { setValue } from "./fill";
import type { AgentFillAnswer } from "./protocol";

/** At most one question every this often. */
export const AGENT_ASK_MS = 2000;
/** How long the page is left to settle after it changes. */
const SETTLE_MS = 300;
/** How long a password waits for its form to be sent. */
export const HOLD_MS = 2 * 60_000;
/** What the password field shows until the form is sent. */
export const STAND_IN = "•".repeat(12);
/** What sends a form, of the elements clicked. */
const BUTTONS = "button, input[type=submit], input[type=button], input[type=image], [role=button]";

type Visible = (element: HTMLElement) => boolean;

/** What the filler needs from its frame; replaced in tests. */
export interface AgentFrame {
  document: Document;
  visible: Visible;
  /** Asks the background (`agent_fill`). */
  ask(password: boolean): Promise<AgentFillAnswer>;
  now(): number;
  later(run: () => void, ms: number): void;
}

/** A login form, and what tells it apart from the frame's other forms. */
interface Form {
  fields: LoginFields;
  key: object;
}

/** A password that waits for its form to be sent. */
interface Held {
  field: HTMLInputElement;
  password: string;
  until: number;
}

/** The stand-in for a field: no longer than it takes. */
function standInFor(field: HTMLInputElement): string {
  const max = field.maxLength;
  return max > 0 && max < STAND_IN.length ? STAND_IN.slice(0, max) : STAND_IN;
}

/** Whether `node` is inside `scope`, through shadow roots too. */
function within(scope: Node, node: Node | null): boolean {
  for (let at: Node | null = node; at; at = at.parentNode ?? (at instanceof ShadowRoot ? at.host : null)) {
    if (at === scope) return true;
  }
  return false;
}

export class AgentFiller {
  /** For each form, what was asked: with or without a password field, and whether it was filled. */
  private readonly asked = new WeakMap<object, Map<boolean, boolean>>();
  private lastAsked = Number.NEGATIVE_INFINITY;
  private scheduled = false;
  private busy = false;
  /** The page changed while a question was out: look again after it. */
  private changed = false;
  /** A question that was not filled may be asked again: the approval came. */
  private again = false;
  private held: Held | null = null;
  /** The fields that were given a stand-in. */
  private readonly stoodIn = new WeakSet<HTMLInputElement>();
  /** Set while filling: the focus moves, and nothing is to be offered then. */
  filling = false;

  constructor(private readonly frame: AgentFrame) {}

  /** The login form to fill: the first with a password field, else a user-name step. */
  private form(): Form | null {
    const forms = findLoginFields(this.frame.document, this.frame.visible);
    const fields = forms.find((found) => found.password) ?? forms[0];
    const field = fields?.password ?? fields?.username;
    if (!fields || !field) return null;
    return { fields, key: field.form ?? this.frame.document };
  }

  /**
   * The page loaded or changed: asks for the form that shows, once for each
   * form and each presence of its password field. `again`: the approval is
   * there (the page's logins said so), so a form asked before is asked anew.
   */
  check(again = false): void {
    this.again ||= again;
    if (this.busy) {
      this.changed = true;
      return;
    }
    if (this.scheduled) return;
    this.scheduled = true;
    const wait = Math.max(SETTLE_MS, this.lastAsked + AGENT_ASK_MS - this.frame.now());
    this.frame.later(() => {
      this.scheduled = false;
      void this.askNow();
    }, wait);
  }

  private async askNow(): Promise<void> {
    const form = this.form();
    const again = this.again;
    this.again = false;
    if (!form) return;
    const password = form.fields.password !== null;
    const asked = this.asked.get(form.key) ?? new Map<boolean, boolean>();
    const before = asked.get(password);
    if (before === true || (before === false && !again)) return;
    this.busy = true;
    this.lastAsked = this.frame.now();
    let answer: AgentFillAnswer;
    try {
      answer = await this.frame.ask(password);
    } catch {
      answer = { filled: false, username: "", password: "" };
    } finally {
      this.busy = false;
    }
    asked.set(password, answer.filled);
    this.asked.set(form.key, asked);
    if (answer.filled) this.fill(form, answer);
    if (this.changed) {
      this.changed = false;
      this.check();
    }
  }

  /**
   * Fills what was given into the form, as it is now: its fields still
   * there, seen and usable. The password field gets the stand-in; the
   * password is held until the form is sent.
   */
  private fill(asked: Form, answer: AgentFillAnswer): void {
    const now = this.form();
    if (!now || now.key !== asked.key) return;
    const { username, password } = now.fields;
    this.filling = true;
    try {
      if (username && answer.username !== "") setValue(username, answer.username);
      // A password only where one was asked for and still is.
      if (password && isPasswordField(password) && answer.password !== "") {
        const held: Held = { field: password, password: answer.password, until: this.frame.now() + HOLD_MS };
        this.held = held;
        this.stoodIn.add(password);
        setValue(password, standInFor(password));
        this.frame.later(() => this.forget(held), HOLD_MS);
      }
    } finally {
      this.filling = false;
    }
  }

  private forget(held: Held | null = this.held): void {
    if (held && this.held === held) {
      held.password = "";
      this.held = null;
    }
  }

  /** Whether `field` shows the stand-in: what was sent is not the user's. */
  standsIn(field: HTMLInputElement): boolean {
    return this.stoodIn.has(field) && field.value === standInFor(field);
  }

  /** Watches `target` (the frame's window) for forms being sent, ahead of the page; until `signal`. */
  listen(target: EventTarget, signal?: AbortSignal): void {
    for (const type of ["click", "keydown", "submit"]) {
      target.addEventListener(type, (event) => this.sending(event), { capture: true, signal });
    }
  }

  /**
   * Something happened that may send the form: if it sends the form of the
   * held password, the password takes the stand-in's place, as if typed.
   */
  sending(event: Event): void {
    const held = this.held;
    if (!held) return;
    if (this.frame.now() >= held.until) {
      this.forget(held);
      return;
    }
    // The page may have drawn the field anew.
    const field = held.field.isConnected
      ? held.field
      : Array.from(this.frame.document.querySelectorAll<HTMLInputElement>("input[type=password]")).find(
          (candidate) => candidate.value === standInFor(candidate),
        );
    // Not if the field now holds something else: the agent typed into it.
    if (!field || !isPasswordField(field) || field.value !== standInFor(field)) return;
    if (!this.sends(event, field)) return;
    const password = held.password;
    this.forget(held);
    this.stoodIn.delete(field);
    put(field, password);
  }

  /** Whether `event` sends the form of `field`. */
  private sends(event: Event, field: HTMLInputElement): boolean {
    const target = event.composedPath()[0] ?? event.target;
    if (!(target instanceof Node)) return false;
    const scope = scopeOf(field);
    switch (event.type) {
      case "submit":
        return target instanceof HTMLFormElement && within(target, field);
      case "keydown":
        return (event as KeyboardEvent).key === "Enter" && target instanceof HTMLInputElement && within(scope, target);
      case "click": {
        const button = target instanceof Element ? target.closest(BUTTONS) : null;
        if (!button || isToggle(button)) return false;
        const owner = (button as HTMLButtonElement).form ?? null;
        return within(scope, button) || (owner !== null && owner === field.form);
      }
      default:
        return false;
    }
  }
}

/** Sets a value as typing would, without moving the focus. */
function put(input: HTMLInputElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  if (setter) setter.call(input, value);
  else input.value = value;
  input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
}
