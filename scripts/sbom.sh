#!/usr/bin/env bash
# Writes the software bills of materials (CycloneDX JSON) of what the Windows
# package ships into one directory (docs/adr/0015-releases-and-updates.md):
#
#   <program>.cdx.json         the crates in each program, for the Windows target
#                              (build dependencies included)
#   desktop-page.cdx.json      the npm packages of the desktop application's page
#   browser-extension.cdx.json the npm packages of the browser extension
#
# The npm lists hold the development packages too (marked as such): the page
# and the extension are compiled from them (Svelte, for one, is compiled in).
#
# Needs cargo-cyclonedx (the release workflow installs the version it pins)
# and npm. The Rust lists give the time SOURCE_DATE_EPOCH says, if it is set.
#
# Usage: scripts/sbom.sh <output directory>
set -euo pipefail

out="${1:?usage: scripts/sbom.sh <output directory>}"
root="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
cd "$root"

# The programs that ship (scripts/package-windows.ps1), by the directory of
# their Cargo package and the name of the executable. The setup ships beside
# the package, which it carries.
PROGRAMS=(
  bins/zp-cli:zp-cli
  bins/zp-vaultd:zp-vaultd
  bins/zp-syncd:zp-syncd
  bins/zp-keyagent:zp-keyagent
  bins/zp-autostart:zp-autostart
  bins/zp-nmh:zp-nmh
  bins/zp-broker:zp-broker
  bins/zp-update:zp-update
  apps/desktop/src-tauri:zeropass
  bins/zp-setup:zp-setup
)

# cargo-cyclonedx writes one file per executable of the workspace, beside its
# Cargo.toml (<name>_bin.cdx.json; <name>-cdylib.cdx.json for libraries).
cargo cyclonedx --format json --spec-version 1.5 --describe binaries \
  --target x86_64-pc-windows-msvc --quiet
for program in "${PROGRAMS[@]}"; do
  dir="${program%%:*}"
  name="${program##*:}"
  mv "$dir/${name}_bin.cdx.json" "$out/$name.cdx.json"
done
# The lists of what does not ship (the Android library, its tools), beside
# the other members of the workspace (crates/*, bins/*, apps/desktop/src-tauri).
find crates bins apps/desktop/src-tauri -mindepth 1 -maxdepth 2 -name '*.cdx.json' -delete

for app in desktop:desktop-page extension:browser-extension; do
  dir="apps/${app%%:*}"
  (cd "$dir" && npm sbom --sbom-format cyclonedx --sbom-type application \
    --package-lock-only) >"$out/${app##*:}.cdx.json"
done

ls -1 "$out"
