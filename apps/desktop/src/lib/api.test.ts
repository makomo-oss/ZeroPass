import { describe, expect, it } from "vitest";

import { domainState, errorMessage, isCommandError, minutesLeft, type Status } from "./api";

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
