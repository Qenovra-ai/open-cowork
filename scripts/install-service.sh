#!/usr/bin/env bash
set -euo pipefail

# Generates systemd (Linux) or launchd (macOS) user service unit for OpenCowork headless daemon (OCW-030).
# Usage: ./scripts/install-service.sh --print-systemd | --print-launchd

MODE="${1:---print-systemd}"
NODE_BIN="$(command -v node || echo /usr/bin/node)"
APP_DIR="${OPENCOWORK_HOME:-$HOME/.opencowork}"
PORT="${OPENCOWORK_PORT:-4173}"
ENTRY="${OPENCOWORK_ENTRY:-$(pwd)/dist/sidecar/apps/cli/src/main.mjs}"

case "$MODE" in
  --print-systemd)
    cat <<EOF
[Unit]
Description=OpenCowork Hardened Control-Plane Daemon
After=network-online.target

[Service]
Type=simple
ExecStart=${NODE_BIN} ${ENTRY} serve --port ${PORT}
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=${APP_DIR}
UMask=0077

[Install]
WantedBy=default.target
EOF
    ;;
  --print-launchd)
    cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>org.opencowork.daemon</string>
  <key>ProgramArguments</key>
  <array>
    <string>${NODE_BIN}</string>
    <string>${ENTRY}</string>
    <string>serve</string>
    <string>--port</string>
    <string>${PORT}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>Umask</key><integer>63</integer>
</dict>
</plist>
EOF
    ;;
  *)
    echo "Usage: $0 --print-systemd | --print-launchd" >&2
    exit 1
    ;;
esac
