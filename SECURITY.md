# Security policy

ZeroPass keeps people's passwords, one-time codes and passkeys: a flaw in it can expose them. Please report vulnerabilities privately, so that a fix can be released before the details are public.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: on this repository's **Security** tab, choose **Report a vulnerability**. Only the maintainers see the report. If that button is not there, open an issue that asks for a private way to send a report, without any detail of the problem.

Please include what you found, how to reproduce it, the version or commit, and what an attacker gains. Never send a real vault file, export, recovery key or password: make a test vault to show the problem.

Fixes are released as new versions and announced in the release notes and a GitHub security advisory, crediting you if you wish.

## Supported versions

During the beta, only the latest release receives fixes. ZeroPass never updates itself: see [the user guide](docs/user/guide.md#update).

## Scope

Everything in this repository: the programs, the browser extension, the Android app, the build and release workflows, and the design in [`docs/`](docs/README.md).

The limits that [How ZeroPass protects your vault](docs/user/security.md#what-zeropass-does-not-protect-against) and the [threat model](docs/threat-model.md) (§7 to §9) describe are known, and not vulnerabilities in themselves. A way around a protection they say holds is one.
