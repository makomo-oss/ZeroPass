import { describe, expect, it } from "vitest";

import {
  agentOutcome,
  domainState,
  errorMessage,
  isCommandError,
  minutesLeft,
  updateWords,
  type AgentRecord,
  type Status,
} from "./api";

describe("errors", () => {
  it("recognises what a command throws", () => {
    const error = { code: "Locked", message: "the password domain is locked", domain: "password" };
    expect(isCommandError(error)).toBe(true);
    expect(errorMessage(error)).toBe("the password domain is locked");
  });

  it("describes anything else", () => {
    expect(isCommandError("text")).toBe(false);
    expect(isCommandError(null)).toBe(false);
    expect(errorMessage(new Error("boom"))).toBe("boom");
    expect(errorMessage("plain")).toBe("plain");
  });
});

describe("status", () => {
  const status: Status = {
    exists: true,
    vault_id: "00",
    device_id: "11",
    domains: [
      { name: "password", available: true, unlocked: true, elsewhere: false },
      { name: "totp", available: true, unlocked: false, elsewhere: false },
    ],
    has_recovery_kit: false,
    sandboxed: true,
  };

  it("finds the state of a domain", () => {
    expect(domainState(status, "password")?.unlocked).toBe(true);
    expect(domainState(status, "totp")?.unlocked).toBe(false);
    expect(domainState(status, "passkey")).toBeUndefined();
  });
});

describe("time left", () => {
  it("is told in minutes and seconds, rounded up", () => {
    expect(minutesLeft(120_000)).toBe("2:00");
    expect(minutesLeft(103_000)).toBe("1:43");
    expect(minutesLeft(1)).toBe("0:01");
    expect(minutesLeft(0)).toBe("0:00");
    expect(minutesLeft(-5)).toBe("0:00");
  });
});

describe("the audit log of AI sign-ins", () => {
  const record = (fields: Partial<AgentRecord>): AgentRecord => ({
    id: "00".repeat(16),
    state: "pending",
    origin: "https://github.com",
    title: "GitHub",
    username: "alice",
    agent: "claude-code 2.1.0",
    requested_ms: 1,
    requested_on: "Desk",
    here: true,
    decided_ms: 0,
    decided_by: "",
    decided_here: false,
    ended_ms: 0,
    remaining_ms: 0,
    failure: "",
    revocable: false,
    ...fields,
  });

  it("tells how each request stands, and who decided", () => {
    expect(agentOutcome(record({ remaining_ms: 5000 }))).toBe("Waits for an answer");
    expect(agentOutcome(record({}))).toBe("Not answered in time");
    expect(agentOutcome(record({ state: "approved", decided_ms: 2, decided_here: true, decided_by: "Desk" }))).toBe(
      "Approved here, not started yet",
    );
    expect(agentOutcome(record({ state: "signing_in", decided_ms: 2, decided_by: "Phone" }))).toBe(
      "Approved on Phone; ZeroPass is signing in",
    );
    expect(agentOutcome(record({ state: "signed_in", decided_ms: 2, decided_here: true }))).toBe(
      "Approved here; ZeroPass signed in",
    );
    expect(agentOutcome(record({ state: "failed", decided_ms: 2, decided_here: true, failure: "needs_user" }))).toBe(
      "Approved here; ZeroPass could not sign in: a step only you can take",
    );
    expect(agentOutcome(record({ state: "failed", failure: "something new" }))).toBe(
      "Approved; ZeroPass could not sign in: the site did not accept it",
    );
    expect(agentOutcome(record({ state: "used", decided_ms: 2, decided_by: "Phone" }))).toBe(
      "Approved on Phone, filled in",
    );
    expect(agentOutcome(record({ state: "expired", decided_ms: 2, decided_by: "Phone" }))).toBe(
      "Approved on Phone, not started in time",
    );
    expect(agentOutcome(record({ state: "expired" }))).toBe("Not answered in time");
    expect(agentOutcome(record({ state: "denied", decided_ms: 2, decided_here: true }))).toBe("Denied here");
    expect(agentOutcome(record({ state: "cancelled" }))).toBe("Cancelled by the agent");
    expect(agentOutcome(record({ state: "revoked" }))).toBe("Revoked");
    // Another device's request, answered here: that device follows on sync.
    expect(
      agentOutcome(record({ here: false, requested_on: "Phone", decided_ms: 2, decided_here: true, decided_by: "Desk" })),
    ).toBe("Answered here; Phone follows when it syncs");
  });
});

describe("update checks", () => {
  it("are told in a sentence", () => {
    expect(
      updateWords({
        status: "available",
        installed: "0.1.0",
        version: "0.1.1",
        notes: "https://github.com/makomo-oss/ZeroPass/releases/tag/v0.1.1",
      }),
    ).toBe("ZeroPass 0.1.1 is available (this is 0.1.0).");
    expect(updateWords({ status: "up-to-date", installed: "0.1.1" })).toBe("ZeroPass 0.1.1 is up to date.");
    expect(updateWords({ status: "unavailable", installed: "0.1.1", reason: "no-key" })).toMatch(/holds no key/);
    expect(updateWords({ status: "unavailable", installed: "0.1.1", reason: "no-release" })).toMatch(
      /^No release of ZeroPass/,
    );
    expect(updateWords({ status: "off" })).toMatch(/turned off/);
    expect(updateWords({ status: "skipped" })).toMatch(/less than 20 hours ago/);
    expect(updateWords({ status: "error", installed: "0.1.1", error: "offline" })).toBe(
      "ZeroPass could not check for updates: offline",
    );
    expect(updateWords({ status: "not-checked" })).toBe("This build of ZeroPass does not check for updates.");
  });
});
