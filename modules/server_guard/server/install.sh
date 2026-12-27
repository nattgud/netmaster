#!/bin/bash
# Vakt: the server half of NetMaster's "Server guard" module.
#   sudo bash install.sh <fingerprint from the module's card>   installs or updates
#   sudo bash install.sh --remove                               removes it again
# It only watches and alerts. It never blocks, closes or opens anything.
set -euo pipefail
SRC="${VAKT_SOURCE:-https://raw.githubusercontent.com/nattgud/netmaster/main/modules/server_guard/server}"
main() {
  [ "$(id -u)" = 0 ] || { echo "Run this as root (sudo)."; exit 1; }
  if [ "${1:-}" = --remove ]; then
    systemctl disable --now vakt 2>/dev/null || true
    rm -rf /opt/vakt /etc/vakt /var/lib/vakt
    rm -f /etc/systemd/system/vakt.service /etc/audit/rules.d/vakt.rules
    systemctl daemon-reload
    command -v augenrules >/dev/null && augenrules --load >/dev/null 2>&1 || true
    echo "Vakt is removed. Also remove its /vakt/ part from your web server. The auditd package is left in place."
    return
  fi
  FP="${1:-}"
  [[ "$FP" =~ ^[0-9a-f]{64}$ ]] || { echo "Usage: install.sh <fingerprint>. It is shown on the Server guard card in NetMaster."; exit 1; }
  command -v systemctl >/dev/null && [ -x /usr/bin/python3 ] || { echo "Vakt needs systemd and Python 3."; exit 1; }
  python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || { echo "Vakt needs Python 3.9 or newer."; exit 1; }

  HERE="$(cd "$(dirname "${BASH_SOURCE[0]:-/nonexistent/x}")" 2>/dev/null && pwd || true)"
  TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
  for f in vakt.py vakt.service vakt.rules; do
    if [ -n "$HERE" ] && [ -f "$HERE/vakt.py" ] && [ -f "$HERE/$f" ]; then cp "$HERE/$f" "$TMP/$f"
    else curl -fsSL "$SRC/$f" -o "$TMP/$f"; fi
  done
  python3 -c 'import ast,sys; ast.parse(open(sys.argv[1], encoding="utf-8").read())' "$TMP/vakt.py"

  # auditd tells which program changed a file. Vakt works without it.
  if ! command -v auditctl >/dev/null && command -v apt-get >/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q auditd >/dev/null || echo "auditd could not be installed. Going on without it."
  fi
  install -d -m 700 /opt/vakt /etc/vakt /var/lib/vakt
  install -m 700 "$TMP/vakt.py" /opt/vakt/vakt.py
  install -m 644 "$TMP/vakt.service" /etc/systemd/system/vakt.service
  # Only where auditd really runs (it cannot in some containers): Vakt alerts when it is installed but stopped.
  if command -v auditctl >/dev/null && systemctl is-active -q auditd; then
    # auditd stops at the first rule whose folder does not exist, so those are left out
    while IFS= read -r line; do
      set -- $line
      [ "${1:-}" != -w ] || [ -d "$(dirname "$2")" ] || continue
      printf '%s\n' "$line"
    done < "$TMP/vakt.rules" > "$TMP/rules"
    install -m 640 "$TMP/rules" /etc/audit/rules.d/vakt.rules
    augenrules --load >/dev/null 2>&1 || true
  fi
  python3 - "$FP" <<'PY'
import json, os, sys
p = "/etc/vakt/config.json"
try:
    c = json.load(open(p))
except (OSError, ValueError):
    c = {}
c["nyckel_sha256"] = sys.argv[1]
with os.fdopen(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
    json.dump(c, f, indent=1)
PY
  systemctl daemon-reload
  systemctl enable -q vakt
  systemctl restart vakt
  sleep 2
  systemctl is-active -q vakt || { echo "Vakt did not start. See: journalctl -u vakt"; exit 1; }
  cat <<'TXT'

Vakt is running. Two things are left:

1. Let your web server pass /vakt/ on, over https. For nginx, inside the server { } block of a site with a certificate:

    location /vakt/ {
        client_max_body_size 1k;
        access_log off;
        proxy_read_timeout 40s;
        proxy_buffering off;
        proxy_pass http://127.0.0.1:8799;
    }

   For Caddy:   reverse_proxy /vakt/* 127.0.0.1:8799

2. In NetMaster, set the address of the Server guard module to   https://your-site/vakt

See what counts as normal right now, and approve it when it looks right:
    sudo python3 /opt/vakt/vakt.py --nulage
    sudo python3 /opt/vakt/vakt.py --godkann
TXT
}
main "$@"
