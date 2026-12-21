#!/usr/bin/env bash
# ProofLock CLI installer (macOS/Linux).
#
#   curl -fsSL https://raw.githubusercontent.com/katepallewarprathmesh-sketch/ProofLock/main/scripts/install.sh | bash
#
# Or from a local clone:  bash scripts/install.sh
# Requires Python 3.9+ (stdlib only, nothing to pip install).
set -euo pipefail

INSTALL_DIR="${PROOFLOCK_INSTALL_DIR:-$HOME/.local/bin}"
RAW_BASE="${PROOFLOCK_RAW_BASE:-https://raw.githubusercontent.com/katepallewarprathmesh-sketch/ProofLock/main}"

mkdir -p "$INSTALL_DIR"

# Prefer a local clone copy (script-relative, then cwd), else download.
SRC=""
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)"
for candidate in "${SCRIPT_DIR:-}/../cli/prooflock.py" "cli/prooflock.py"; do
  if [ -n "$candidate" ] && [ -f "$candidate" ]; then
    SRC="$candidate"
    break
  fi
done

if [ -n "$SRC" ]; then
  cp "$SRC" "$INSTALL_DIR/prooflock"
else
  echo "Downloading ProofLock CLI from $RAW_BASE/cli/prooflock.py"
  curl -fsSL "$RAW_BASE/cli/prooflock.py" -o "$INSTALL_DIR/prooflock"
fi
chmod +x "$INSTALL_DIR/prooflock"

if ! command -v python3 >/dev/null 2>&1; then
  echo "note: python3 not found on PATH — install Python 3.9+ (https://www.python.org/downloads/) to run the CLI." >&2
fi

case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    echo "note: $INSTALL_DIR is not on your PATH yet. Add this to your shell rc:"
    echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
    ;;
esac

echo "Installed: $INSTALL_DIR/prooflock"
echo "Try (inside a ProofLock checkout, or with a gateway running):"
echo "  prooflock up        # auto-starts the local gateway stack"
echo "  prooflock authorize --amount 65.00 --auto-up"
