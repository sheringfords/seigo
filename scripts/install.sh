#!/bin/sh
set -eu

REPO="sheringfords/seigo"
SIGNER="${REPO}/.github/workflows/release.yml"
INSTALL_DIR="${SEIGO_INSTALL_DIR:-$HOME/.local/bin}"
VERSION=""
DRY_RUN=0
ALLOW_UNVERIFIED=0

usage() {
  cat <<EOF
Install the prebuilt Seigo binary.

Usage:
  sh install.sh [--version v1.5.0] [--install-dir ~/.local/bin] [--allow-unverified] [--dry-run]

It checks the SHA-256 of the binary, and with "gh attestation verify" that the
release workflow of ${REPO} built it from that tag. Without the GitHub CLI
(https://cli.github.com, signed in), or if that check fails, it installs nothing.

  --allow-unverified  install without the attestation check. SHA256SUMS comes from
                      the same place as the binary, so it then only finds a damaged
                      download, and not one that somebody replaced. Releases up to
                      v1.4.0 have no attestation and need this.
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      if [ "$#" -lt 2 ] || [ -z "$2" ]; then
        echo "error: --version requires a value" >&2
        usage >&2
        exit 2
      fi
      VERSION="$2"
      shift 2
      ;;
    --install-dir)
      if [ "$#" -lt 2 ] || [ -z "$2" ]; then
        echo "error: --install-dir requires a value" >&2
        usage >&2
        exit 2
      fi
      INSTALL_DIR="$2"
      shift 2
      ;;
    --allow-unverified)
      ALLOW_UNVERIFIED=1
      shift 1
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

if [ -z "$VERSION" ] || [ "$VERSION" = "latest" ]; then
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
  if [ "$ALLOW_UNVERIFIED" -eq 1 ]; then
    echo "dry-run: attestation=not checked (--allow-unverified)"
  else
    echo "dry-run: attestation=gh attestation verify, signed by ${SIGNER}"
  fi
  echo "dry-run: destination=${INSTALL_DIR}/seigo"
  exit 0
fi

# Asked before the download, so that nothing is fetched in vain.
if [ "$ALLOW_UNVERIFIED" -eq 0 ] && ! command -v gh >/dev/null 2>&1; then
  cat >&2 <<EOF
error: the GitHub CLI (gh) is not installed, so nothing can show who built this binary.
  Install it from https://cli.github.com and run: gh auth login
  Or build Seigo yourself: go install github.com/${REPO}/cmd/seigo@${VERSION}
  Or install without that check: --allow-unverified
EOF
  exit 1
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

if [ "$ALLOW_UNVERIFIED" -eq 1 ]; then
  CHECKED="SHA-256 only, provenance NOT verified"
  echo "warning: --allow-unverified: nothing shows who built this binary" >&2
else
  # The tag is part of the check: a genuine binary of another release fails.
  if ! gh attestation verify "${TMP_DIR}/${ASSET}" --repo "$REPO" --signer-workflow "$SIGNER" \
    --source-ref "refs/tags/${VERSION}" --deny-self-hosted-runners >"${TMP_DIR}/attestation.log" 2>&1; then
    cat "${TMP_DIR}/attestation.log" >&2
    cat >&2 <<EOF
error: ${ASSET} (${VERSION}) has no valid build attestation. Nothing was installed.
  If gh is not signed in: gh auth login
  Releases up to v1.4.0 have no attestation: --allow-unverified installs them
  In any other case do not use this binary, and report it: see SECURITY.md
EOF
    exit 1
  fi
  CHECKED="SHA-256 and build attestation verified"
fi

mkdir -p "$INSTALL_DIR"
chmod 0755 "${TMP_DIR}/${ASSET}"
mv "${TMP_DIR}/${ASSET}" "${INSTALL_DIR}/seigo"

echo "Installed seigo (${VERSION}) to ${INSTALL_DIR}/seigo (${CHECKED})"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Add ${INSTALL_DIR} to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
