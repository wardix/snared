#!/bin/sh
set -eu

if ! getent group snared >/dev/null 2>&1; then
    groupadd --system snared 2>/dev/null || addgroup --system snared 2>/dev/null || true
fi

if ! getent passwd snared >/dev/null 2>&1; then
    useradd --system --gid snared --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin snared 2>/dev/null || \
        adduser --system --ingroup snared --no-create-home --disabled-login snared 2>/dev/null || true
fi

if [ -d /etc/snared ]; then
    chown root:snared /etc/snared 2>/dev/null || true
    chmod 0750 /etc/snared 2>/dev/null || true
fi

if [ -f /etc/snared/config.toml ]; then
    chown root:snared /etc/snared/config.toml 2>/dev/null || true
    chmod 0640 /etc/snared/config.toml 2>/dev/null || true
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
