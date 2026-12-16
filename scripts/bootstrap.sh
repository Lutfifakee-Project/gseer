#!/bin/sh
# bootstrap.sh — GSEER install → setup → ready, in one command.
#
#     sh bootstrap.sh [gseer-user] [gseer-dataset-user]
#
# Defaults: Lutfifakee-Project/gseer + Lutfifakee-Project/gseer-dataset.
#
# What it does:
#   1. resolves the newest core release for this OS/arch (GitHub API),
#   2. downloads and installs the binary (./gseer in the current dir),
#   3. runs `gseer setup --pack <latest dataset pack URL>` (https fetch,
#      fully verified by the core before anything is installed),
#   4. verifies with `gseer doctor` and prints the first search command.
#
# Honest notes: no sudo is used or needed (everything lands in the current
# directory and $HOME/.gseer); the GitHub API is unauthenticated (60
# requests/hour — a rate-limit error prints the manual URLs instead).
set -eu

GSEER_REPO="${1:-Lutfifakee-Project/gseer}"
DATASET_REPO="${2:-Lutfifakee-Project/gseer-dataset}"

say() { printf '\n[bootstrap] %s\n' "$*"; }
die() { printf '[bootstrap] ERROR: %s\n' "$*" >&2; exit 1; }

command -v curl >/dev/null 2>&1 || die "curl is required (install it, then rerun)"
HAS_JQ=0
command -v jq >/dev/null 2>&1 && HAS_JQ=1
[ "$HAS_JQ" = "1" ] || say "jq not found — asset lookup falls back to grep (works, less pretty)"

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$os" in
  linux|darwin) ;;
  *) die "unsupported OS '$os' (linux/darwin are shipped; windows: download gseer-*-windows-amd64.exe manually)" ;;
esac
arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) arch="amd64" ;;
  aarch64|arm64) arch="arm64" ;;
  *) die "unsupported architecture '$arch'" ;;
esac
# release assets are versioned (gseer-0.4.2-linux-amd64) — match by pattern,
# never by a hardcoded version
pattern="^gseer-[0-9]+\.[0-9]+\.[0-9]+-$os-$arch\$"
say "OS/arch: $os/$arch"

say "resolving newest core release ($GSEER_REPO)…"
api="https://api.github.com/repos/$GSEER_REPO/releases/latest"
release_json="$(curl -fsSL --max-time 60 "$api")" || die "cannot reach $api (rate limit? network?) — manual install: https://github.com/$GSEER_REPO/releases/latest"
if [ "$HAS_JQ" = "1" ]; then
  url="$(printf '%s' "$release_json" | jq -r --arg p "$pattern" '.assets[] | select(.name | test($p)) | .browser_download_url' | head -1)"
  tag="$(printf '%s' "$release_json" | jq -r '.tag_name')"
else
  url="$(printf '%s' "$release_json" | grep -oE "\"browser_download_url\": *\"[^\"]*gseer-[0-9.]+-$os-$arch\"" | grep -o 'https[^"]*' | head -1)"
  tag="$(printf '%s' "$release_json" | grep -o '"tag_name": *"[^"]*"' | head -1 | sed 's/.*"\(.*\)"/\1/')"
fi
[ -n "$url" ] || die "no asset matching $pattern in $tag — check https://github.com/$GSEER_REPO/releases/latest"
say "core $tag found: https://github.com/$GSEER_REPO/releases/download/$tag/$(basename "$url")"

say "downloading core binary…"
curl -fsSL --max-time 300 -o gseer "$url" || die "binary download failed"
chmod 0755 gseer
./gseer -v

say "setup: fetching + verifying the newest dataset pack (https)…"
pack_url="https://github.com/$DATASET_REPO/releases/latest/download/pack.tar.gz"
./gseer setup --pack "$pack_url" || die "setup failed — if the dataset repo has no release yet, trigger it: workflow 'Dataset update' → Run workflow (https://github.com/$DATASET_REPO/actions)"

say "verifying installation…"
./gseer doctor

say "READY. try:"
printf '  ./gseer search "app=wordpress"\n'
printf '  ./gseer search "tld=id"\n'
printf '  ./gseer update   # pull the newest dataset anytime\n'
