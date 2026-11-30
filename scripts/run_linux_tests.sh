#!/usr/bin/env bash
# Run the pytest suite on Linux with only the runtime requirements + pytest,
# i.e. the same packages Streamlit Community Cloud installs from requirements.txt.
#   bash scripts/run_linux_tests.sh [output-file]
set -u
cd "$(dirname "$0")/.."
OUT="${1:-evidence/deployment/linux/linux_pytest_output.txt}"
VENV="/tmp/secretshield-venv"
mkdir -p "$(dirname "$OUT")"
{
  echo "=== SecretShield Linux test run ==="
  echo "Executed (UTC): $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  echo "Kernel: $(uname -srm)"
  grep PRETTY_NAME /etc/os-release
  python3 --version
  echo
  echo "\$ python3 -m venv $VENV"
  python3 -m venv "$VENV" || exit 1
  echo "\$ pip install -r requirements.txt 'pytest>=8.0,<9.0'"
  "$VENV/bin/pip" install -q --disable-pip-version-check -r requirements.txt 'pytest>=8.0,<9.0' || exit 1
  "$VENV/bin/pip" list --disable-pip-version-check 2>/dev/null | grep -i -E '^(streamlit|pytest|pandas|numpy|pyarrow|tornado) '
  echo
  echo "\$ python -m pytest -v -p no:cacheprovider"
  PYTHONDONTWRITEBYTECODE=1 "$VENV/bin/python" -m pytest -v -p no:cacheprovider
  echo "pytest exit code: $?"
} > "$OUT" 2>&1
tail -n 3 "$OUT"
