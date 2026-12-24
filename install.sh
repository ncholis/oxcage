#!/bin/sh
# oxcage installer for Linux and macOS (x86_64, aarch64).
#
#   curl -fsSL https://raw.githubusercontent.com/oxcorp-id/oxcage/main/install.sh | sh
#
# Environment:
#   OXCAGE_VERSION      release tag to install (default: latest), e.g. v0.1.0
#   OXCAGE_INSTALL_DIR  target directory (default: $HOME/.local/bin)
set -eu

REPO="oxcorp-id/oxcage"
INSTALL_DIR="${OXCAGE_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${OXCAGE_VERSION:-latest}"

err() {
  echo "oxcage-install: $*" >&2
  exit 1
}

need() {
  command -v "$1" >/dev/null 2>&1 || err "required command not found: $1"
}

fetch() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q --https-only -O "$2" "$1"
  else
    err "curl or wget is required"
  fi
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    err "sha256sum or shasum is required"
  fi
}

need uname
need tar
need mktemp

case "$(uname -s)" in
  Linux) os="unknown-linux-gnu" ;;
  Darwin) os="apple-darwin" ;;
  *) err "unsupported OS: $(uname -s). Windows: use install.ps1" ;;
esac

case "$(uname -m)" in
  x86_64 | amd64) arch="x86_64" ;;
  aarch64 | arm64) arch="aarch64" ;;
  *) err "unsupported architecture: $(uname -m)" ;;
esac

target="${arch}-${os}"
asset="oxcage-${target}.tar.gz"
if [ "$VERSION" = "latest" ]; then
  base="https://github.com/${REPO}/releases/latest/download"
else
  base="https://github.com/${REPO}/releases/download/${VERSION}"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

echo "oxcage-install: downloading ${asset} (${VERSION})"
fetch "${base}/${asset}" "${tmp}/${asset}"
fetch "${base}/${asset}.sha256" "${tmp}/${asset}.sha256"

expected="$(cut -d' ' -f1 <"${tmp}/${asset}.sha256")"
actual="$(sha256 "${tmp}/${asset}")"
[ -n "$expected" ] && [ "$expected" = "$actual" ] ||
  err "checksum mismatch for ${asset} (expected ${expected}, got ${actual})"

tar -xzf "${tmp}/${asset}" -C "$tmp"
mkdir -p "$INSTALL_DIR"
install -m 0755 "${tmp}/oxcage" "${INSTALL_DIR}/oxcage" 2>/dev/null || {
  cp "${tmp}/oxcage" "${INSTALL_DIR}/oxcage"
  chmod 0755 "${INSTALL_DIR}/oxcage"
}

echo "oxcage-install: installed ${INSTALL_DIR}/oxcage"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "oxcage-install: add ${INSTALL_DIR} to PATH, e.g. export PATH=\"${INSTALL_DIR}:\$PATH\"" ;;
esac
"${INSTALL_DIR}/oxcage" --version
