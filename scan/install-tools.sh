#!/usr/bin/env bash
# Install the pinned scanner versions on a CI agent, verifying each download
# against a SHA-256 pinned here (not one fetched next to the binary).
# Linux x64 (Microsoft-hosted, GitHub runners) and macOS arm64 (the self-hosted
# agent). Bump a version: update VERSION and both hashes in one reviewed PR.
set -euo pipefail

SEMGREP_VERSION=1.189.0
GITLEAKS_VERSION=8.30.1
SYFT_VERSION=1.58.0
GRYPE_VERSION=0.124.0

BIN="${TOOLS_BIN:-$HOME/.local/semgrep-try/bin}"
mkdir -p "$BIN"

case "$(uname -s)/$(uname -m)" in
  Linux/x86_64)  PLAT=linux;  GL_ARCH=linux_x64;    ANCHORE_ARCH=linux_amd64 ;;
  Darwin/arm64)  PLAT=darwin; GL_ARCH=darwin_arm64; ANCHORE_ARCH=darwin_arm64 ;;
  *) echo "unsupported agent platform $(uname -s)/$(uname -m)" >&2; exit 1 ;;
esac

# Bash 3.2 (stock macOS) has no associative arrays, hence a case.
sha_for() {
  case "$1_$PLAT" in
    gitleaks_linux)  echo 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb ;;
    gitleaks_darwin) echo b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5 ;;
    syft_linux)      echo 8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8 ;;
    syft_darwin)     echo 24818be31c9473ad791e80802412e0942da8a2747facb53432b0c3053a699053 ;;
    grype_linux)     echo eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe ;;
    grype_darwin)    echo 0b7a3ebc5060c8b5d45c3f888c8d51c7d07b722326618c4bd3b1cfcffc5ed2e8 ;;
  esac
}

fetch() { # name url
  local name=$1 url=$2 tmp
  if [ -x "$BIN/$name" ] && [ -f "$BIN/.$name-$3" ]; then echo "$name $3 cached"; return; fi
  tmp=$(mktemp -d)
  curl -fsSL "$url" -o "$tmp/pkg.tgz"
  echo "$(sha_for "$name")  $tmp/pkg.tgz" | shasum -a 256 -c - >/dev/null \
    || { echo "checksum mismatch for $name" >&2; exit 1; }
  tar -xzf "$tmp/pkg.tgz" -C "$tmp" "$name"
  install -m 0755 "$tmp/$name" "$BIN/$name"
  touch "$BIN/.$name-$3"
  rm -rf "$tmp"
  echo "$name $3 installed"
}

fetch gitleaks "https://github.com/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION/gitleaks_${GITLEAKS_VERSION}_$GL_ARCH.tar.gz" "$GITLEAKS_VERSION"
fetch syft "https://github.com/anchore/syft/releases/download/v$SYFT_VERSION/syft_${SYFT_VERSION}_$ANCHORE_ARCH.tar.gz" "$SYFT_VERSION"
fetch grype "https://github.com/anchore/grype/releases/download/v$GRYPE_VERSION/grype_${GRYPE_VERSION}_$ANCHORE_ARCH.tar.gz" "$GRYPE_VERSION"

# Semgrep CE from PyPI, pinned, in its own venv so it can't clash with the app.
if [ ! -x "$BIN/semgrep" ] || ! "$BIN/semgrep" --version 2>/dev/null | grep -qx "$SEMGREP_VERSION"; then
  python3 -m venv "$BIN/../semgrep-venv"
  "$BIN/../semgrep-venv/bin/pip" install --quiet --disable-pip-version-check "semgrep==$SEMGREP_VERSION"
  ln -sf "$BIN/../semgrep-venv/bin/semgrep" "$BIN/semgrep"
fi
echo "semgrep $("$BIN/semgrep" --version) ready"

# Make the tools visible to later steps on either CI system.
[ -n "${GITHUB_PATH:-}" ] && echo "$BIN" >> "$GITHUB_PATH"
[ -n "${TF_BUILD:-}" ] && echo "##vso[task.prependpath]$BIN"
echo "tools in $BIN"
