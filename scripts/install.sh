#!/bin/sh
set -eu

REPO="sheringfords/seigo"
INSTALL_DIR="${SEIGO_INSTALL_DIR:-$HOME/.local/bin}"
VERSION=""
DRY_RUN=0

usage() {
  cat <<EOF
Install Seigo prebuilt binary with SHA-256 verification.

Usage:
  sh install.sh [--version v0.3.0] [--install-dir ~/.local/bin] [--dry-run]
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      VERSION="${2:-}"
      shift 2
      ;;
    --install-dir)
      INSTALL_DIR="${2:-}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift 1
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

detect_os() {
  case "$(uname -s)" in
    Darwin) echo "darwin" ;;
    Linux) echo "linux" ;;
    *)
      echo "unsupported OS: $(uname -s) (expected Darwin or Linux)" >&2
      exit 1
      ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    arm64|aarch64) echo "arm64" ;;
    *)
      echo "unsupported architecture: $(uname -m) (expected amd64 or arm64)" >&2
      exit 1
      ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "error: neither sha256sum nor shasum found" >&2
    exit 1
  fi
}

OS="$(detect_os)"
ARCH="$(detect_arch)"
ASSET="seigo-${OS}-${ARCH}"

if [ -z "$VERSION" ]; then
  if [ "$DRY_RUN" -eq 1 ]; then
    VERSION="latest"
  else
    VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
    if [ -z "$VERSION" ]; then
      echo "error: could not determine latest release tag from GitHub" >&2
      exit 1
    fi
  fi
fi

if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

BIN_URL="${BASE_URL}/${ASSET}"
SUMS_URL="${BASE_URL}/SHA256SUMS"

if [ "$DRY_RUN" -eq 1 ]; then
  echo "dry-run: os=${OS} arch=${ARCH} version=${VERSION}"
  echo "dry-run: binary=${BIN_URL}"
  echo "dry-run: checksums=${SUMS_URL}"
  echo "dry-run: destination=${INSTALL_DIR}/seigo"
  exit 0
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

echo "Downloading ${ASSET} (${VERSION})..."
curl -fsSL "$BIN_URL" -o "${TMP_DIR}/${ASSET}"
curl -fsSL "$SUMS_URL" -o "${TMP_DIR}/SHA256SUMS"

EXPECTED="$(awk -v name="$ASSET" '$2 == name {print $1}' "${TMP_DIR}/SHA256SUMS")"
if [ -z "$EXPECTED" ]; then
  echo "error: ${ASSET} not found in SHA256SUMS" >&2
  exit 1
fi

ACTUAL="$(sha256_file "${TMP_DIR}/${ASSET}")"
if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "error: SHA-256 mismatch for ${ASSET}" >&2
  echo "  expected: ${EXPECTED}" >&2
  echo "  actual:   ${ACTUAL}" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
chmod 0755 "${TMP_DIR}/${ASSET}"
mv "${TMP_DIR}/${ASSET}" "${INSTALL_DIR}/seigo"

echo "Installed seigo (${VERSION}) to ${INSTALL_DIR}/seigo (SHA-256 verified)"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Add ${INSTALL_DIR} to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
