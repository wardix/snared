#!/bin/sh
set -eu

# Only stop/disable on full removal (Debian: "remove", RPM: "$1 = 0")
if [ "${1:-}" = "remove" ] || [ "${1:-}" = "0" ]; then
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl disable --now snared.service >/dev/null 2>&1 || true
    fi
fi
