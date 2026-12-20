#!/bin/bash
# ReadOnlyEnum v4 launcher for Linux: run it (double-click and choose Run, or 'Run as a Program') to open the web interface.
# Keep this file in the same folder as ReadOnlyEnumv4.py.
case "$0" in
    */*) cd "${0%/*}" || exit 1 ;;
esac
pause_and_exit() {
    echo
    read -r -p "  Press Enter to close this window." _
    exit "$1"
}
if [ ! -f "ReadOnlyEnumv4.py" ]; then
    echo
    echo "  ReadOnlyEnumv4.py was not found next to this launcher."
    echo "  Put ReadOnlyEnum_Linux.sh and ReadOnlyEnumv4.py in the same folder, then try again."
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
    echo "  ReadOnlyEnum needs Python 3.8 or later, and it was not found on this computer."
    echo "  Install it with your package manager (for example: sudo apt install python3, or sudo dnf install python3),"
    echo "  then run this launcher again."
    pause_and_exit 1
fi
echo
echo "  Starting ReadOnlyEnum. Your browser opens the web interface."
echo "  Keep this window open while you use ReadOnlyEnum. Close it or press Ctrl+C to stop."
echo "  Your work is saved automatically in the ReadOnlyEnum_Results folder next to this launcher."
echo
"$PY" "ReadOnlyEnumv4.py" "$@"
echo
echo "  ReadOnlyEnum has stopped."
pause_and_exit 0
