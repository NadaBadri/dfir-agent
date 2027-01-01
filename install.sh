#!/usr/bin/env bash
# dfir-agent — one-command installer (Python venv + CLI + OpenCode skill/agent)
set -uo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'
OK="${GREEN}✔${NC}"; MISS="${RED}✘${NC}"; INFO="${CYAN}▸${NC}"

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILL_NAME="dfir-agent"
DO_SKILL=1
DO_UNINSTALL=0
SKIP_DEPS="${DFIR_SKIP_PIP:-0}"

usage() {
    cat <<EOF
Usage: bash install.sh [options]

Options:
  --no-skill     Install the Python package + CLI only (skip OpenCode skill/agent registration)
  --uninstall    Remove CLI symlink and OpenCode skill/agent registration (keeps .venv and cases)
  --help         Show this help

Installs:
  1. Python virtualenv at $REPO_DIR/.venv with all dependencies
  2. Console command at ~/.local/bin/dfir-agent -> $REPO_DIR/.venv/bin/dfir-agent
  3. OpenCode skill  ~/.config/opencode/skills/dfir-agent/SKILL.md
     OpenCode agent  ~/.config/opencode/agents/dfir.md

Requires: Python >= 3.10, internet access for pip, Linux (Sleuth Kit + GNU strings for disk/memory analysis).
The API key is NOT stored by this script: dfir-agent reuses the existing OpenCode credential
(~/.local/share/opencode/opencode.db, integration "opencode") or DFIR_API_KEY / OPENCODE_API_KEY.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-skill) DO_SKILL=0; shift ;;
        --uninstall) DO_UNINSTALL=1; shift ;;
        --help|-h) usage; exit 0 ;;
        *) echo "Unknown option: $1"; usage; exit 2 ;;
    esac
done

if [[ "$DO_UNINSTALL" == "1" ]]; then
    echo -e "${BOLD}dfir-agent — Uninstall${NC}"
    if [[ -L "$HOME/.local/bin/dfir-agent" ]]; then
        rm -f "$HOME/.local/bin/dfir-agent" && echo -e "  ${OK} Removed ~/.local/bin/dfir-agent"
    fi
    for d in "$HOME/.config/opencode/skills/$SKILL_NAME"; do
        if [[ -d "$d" ]]; then rm -rf "$d" && echo -e "  ${OK} Removed $d"; fi
    done
    if [[ -f "$HOME/.config/opencode/agents/dfir.md" ]]; then
        rm -f "$HOME/.config/opencode/agents/dfir.md" && echo -e "  ${OK} Removed ~/.config/opencode/agents/dfir.md"
    fi
    echo -e "  ${INFO} Kept $REPO_DIR/.venv and case data."
    exit 0
fi

echo -e "${CYAN}dfir-agent — Install${NC}"

# ── 1. Python environment ─────────────────────────────────────────
echo -e "${BOLD}[1/3]${NC} Python environment"
if ! command -v python3 >/dev/null 2>&1; then
    echo -e "  ${MISS} python3 not found"; exit 1
fi
PYVER="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
if [[ -d "$REPO_DIR/.venv" ]]; then
    # A copied/moved virtualenv keeps shebangs pointing at the old host/path (e.g. after copying
    # a Linux checkout from one machine or WSL distro to another). Rebuild it instead of failing later.
    _pip_shebang="$(head -1 "$REPO_DIR/.venv/bin/pip" 2>/dev/null || true)"
    if [[ "$_pip_shebang" != "#!$REPO_DIR/.venv/bin/python"* ]] || ! "$REPO_DIR/.venv/bin/python" -c 'import sys' >/dev/null 2>&1; then
        echo -e "  ${YELLOW}!${NC} Existing .venv belongs to another path/host — rebuilding"
        rm -rf "$REPO_DIR/.venv"
    fi
fi
if [[ ! -d "$REPO_DIR/.venv" ]]; then
    python3 -m venv "$REPO_DIR/.venv" || { echo -e "  ${MISS} failed to create virtualenv (on Debian/Ubuntu: sudo apt install python3-venv)"; exit 1; }
    echo -e "  ${OK} Created $REPO_DIR/.venv (Python $PYVER)"
else
    echo -e "  ${OK} Using existing $REPO_DIR/.venv"
fi
if [[ "$SKIP_DEPS" != "1" ]]; then
    "$REPO_DIR/.venv/bin/python" -m pip install -q --upgrade pip 2>/dev/null || true
    if "$REPO_DIR/.venv/bin/python" -m pip install -q -e "$REPO_DIR[dev]" 2>/tmp/dfir_agent_pip.err; then
        echo -e "  ${OK} Installed package + dependencies (python-evtx, volatility3, libewf-python, regipy)"
    else
        echo -e "  ${MISS} pip install failed:"; tail -5 /tmp/dfir_agent_pip.err | sed 's/^/      /'
        echo -e "  ${INFO} Try manually: $REPO_DIR/.venv/bin/pip install -e '$REPO_DIR[dev]'"
        exit 1
    fi
else
    echo -e "  ${INFO} DFIR_SKIP_PIP=1 — skipped pip install"
fi

# ── 2. CLI symlink ────────────────────────────────────────────────
echo -e "${BOLD}[2/3]${NC} CLI command"
mkdir -p "$HOME/.local/bin"
ln -sfn "$REPO_DIR/.venv/bin/dfir-agent" "$HOME/.local/bin/dfir-agent"
echo -e "  ${OK} ~/.local/bin/dfir-agent -> $REPO_DIR/.venv/bin/dfir-agent"
case ":$PATH:" in
    *":$HOME/.local/bin:"*) : ;;
    *) echo -e "  ${YELLOW}!${NC} ~/.local/bin is not in PATH — add: export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
esac

# ── 3. OpenCode skill + agent ────────────────────────────────────
echo -e "${BOLD}[3/3]${NC} OpenCode integration"
if [[ "$DO_SKILL" == "1" ]]; then
    SKILL_DST="$HOME/.config/opencode/skills/$SKILL_NAME"
    mkdir -p "$SKILL_DST" "$HOME/.config/opencode/agents"
    if [[ -f "$REPO_DIR/SKILL.md" ]]; then
        cp "$REPO_DIR/SKILL.md" "$SKILL_DST/SKILL.md"
        for extra in DETECTIONS.md; do
            [[ -f "$REPO_DIR/docs/$extra" ]] && cp "$REPO_DIR/docs/$extra" "$SKILL_DST/$extra"
        done
        echo -e "  ${OK} Skill → $SKILL_DST/SKILL.md"
    else
        echo -e "  ${MISS} SKILL.md missing in repo"
    fi
    if [[ -f "$REPO_DIR/agents/dfir.md" ]]; then
        cp "$REPO_DIR/agents/dfir.md" "$HOME/.config/opencode/agents/dfir.md"
        echo -e "  ${OK} Agent → ~/.config/opencode/agents/dfir.md"
    else
        echo -e "  ${MISS} agents/dfir.md missing in repo"
    fi
else
    echo -e "  ${INFO} skipped (--no-skill)"
fi

# ── Verify ────────────────────────────────────────────────────────
echo ""
echo -e "${BOLD}Verification${NC}"
"$REPO_DIR/.venv/bin/dfir-agent" doctor 2>&1 | sed -n '1,24p' | sed 's/^/  /'
echo ""
echo -e "${GREEN}Installation complete.${NC}"
echo -e "  ${INFO} Web interface (browser dashboard):"
echo -e "      dfir-agent serve            # then open http://localhost:8765 (WSL2 forwards from Windows)"
echo -e "  ${INFO} Analyze evidence:"
echo -e "      dfir-agent analyze evidence.evtx memory.raw disk.E01 --case-dir cases/incident-001"
echo -e "  ${INFO} Deterministic only (no LLM):"
echo -e "      dfir-agent analyze evidence.evtx --no-llm --case-dir cases/incident-001"
echo -e "  ${INFO} Verify API connectivity:"
echo -e "      dfir-agent doctor --check-api"
echo -e "  ${INFO} Using OpenCode:"
echo -e "      opencode run \"Investigate /path/to/evidence with dfir-agent\" --agent dfir"
echo -e "  ${INFO} Docs: $REPO_DIR/README.md  |  $REPO_DIR/docs/ARCHITECTURE.md"
