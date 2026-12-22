#!/bin/bash
# OTRiskGRC launcher for Linux: run it (double-click and choose Run, or 'Run as a Program') to open the web interface.
# Keep this file in the same folder as OTRiskGRC.py.
case "$0" in
    */*) cd "${0%/*}" || exit 1 ;;
esac
pause_and_exit() {
    echo
    read -r -p "  Press Enter to close this window." _
    exit "$1"
}
if [ ! -f "OTRiskGRC.py" ]; then
    echo
    echo "  OTRiskGRC.py was not found next to this launcher."
    echo "  Put OTRiskGRC_Linux.sh and OTRiskGRC.py in the same folder, then try again."
    pause_and_exit 1
fi
PY=""
for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >/dev/null 2>&1; then
        PY="$candidate"
        break
    fi
done
if [ -z "$PY" ]; then
    echo
    echo "  OTRiskGRC needs Python, and Python 3.8 or later was not found on this computer. Install the latest Python."
    echo "  Install it with your package manager (for example: sudo apt install python3, or sudo dnf install python3),"
    echo "  then run this launcher again."
    pause_and_exit 1
fi
echo
echo "  Starting OTRiskGRC. Your browser opens the web interface."
echo "  Keep this window open while you use OTRiskGRC. Close it or press Ctrl+C to stop."
echo "  Every project is saved in the OTRiskGRC database next to this launcher. Keep OTRiskGRC.py, the launchers and the database together."
echo
"$PY" "OTRiskGRC.py" "$@"
echo
echo "  OTRiskGRC has stopped."
pause_and_exit 0
