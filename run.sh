#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

VENV_DIR="$ROOT_DIR/.venv"

setup_venv() {
  if [ ! -d "$VENV_DIR" ]; then
    echo "[*] Creating isolated virtual environment in $VENV_DIR (PEP 668 safe)..."
    if ! python3 -m venv "$VENV_DIR"; then
      echo "[!] Failed to create venv. On Kali/Debian/Ubuntu, install: sudo apt update && sudo apt install -y python3-venv python3-full"
      return 1
    fi
  fi
  # shellcheck disable=SC1091
  source "$VENV_DIR/bin/activate"
  if ! python -c "import yaml, streamlit, pytest" >/dev/null 2>&1; then
    echo "[*] Installing SOCPulse dependencies inside .venv..."
    python -m pip install --quiet --upgrade pip
    python -m pip install -r requirements.txt
  fi
}

usage() {
  cat <<EOF
SOCPulse Launcher (Kali / Debian PEP 668 Safe)

Usage:
  ./run.sh --live        Run CLI triage against live Linux host logs
  ./run.sh --web-ui      Launch built-in zero-dependency web dashboard (127.0.0.1:8765)
  ./run.sh --streamlit   Install .venv deps if needed and launch Streamlit dashboard
  ./run.sh --test        Run full pytest verification suite
  ./run.sh               Interactive mode selector
EOF
}

case "${1:-}" in
  --help|-h)
    usage
    exit 0
    ;;
  --live)
    if python3 -c "import yaml" >/dev/null 2>&1; then
      python3 main.py --live --limit 500
    else
      setup_venv
      python main.py --live --limit 500
    fi
    exit 0
    ;;
  --web-ui)
    if python3 -c "import yaml" >/dev/null 2>&1; then
      python3 main.py --web-ui --live --limit 500
    else
      setup_venv
      python main.py --web-ui --live --limit 500
    fi
    exit 0
    ;;
  --streamlit)
    setup_venv
    streamlit run app.py
    exit 0
    ;;
  --test)
    setup_venv
    pytest tests/ -v
    exit 0
    ;;
esac

echo "========================================"
echo "  SOCPulse - Defensive SOC Workbench"
echo "========================================"
echo "1. Live Host CLI Triage (python3 main.py --live --limit 500)"
echo "2. Built-in Local Web Workbench (127.0.0.1:8765)"
echo "3. Full Streamlit SOC Dashboard (.venv)"
echo "4. Run Automated Pytest Suite (.venv)"
echo ""
read -r -p "Choose option [1-4]: " choice

case "$choice" in
  1)
    if python3 -c "import yaml" >/dev/null 2>&1; then
      python3 main.py --live --limit 500
    else
      setup_venv
      python main.py --live --limit 500
    fi
    ;;
  2)
    if python3 -c "import yaml" >/dev/null 2>&1; then
      python3 main.py --web-ui --live --limit 500
    else
      setup_venv
      python main.py --web-ui --live --limit 500
    fi
    ;;
  3)
    setup_venv
    streamlit run app.py
    ;;
  4)
    setup_venv
    pytest tests/ -v
    ;;
  *)
    echo "Invalid option: $choice"
    exit 1
    ;;
esac
