#!/bin/bash
# The server half of NetMaster's "Server guard" module.
#   sudo bash install.sh <fingerprint from the module's card>   installs
#   sudo bash install.sh                                        updates (NetMaster's Update button does the same)
#   sudo bash install.sh --remove                               removes it again
# It only watches and alerts. It never blocks, closes or opens anything.
# An update that does not start is taken back: the version that ran before is started again.
set -euo pipefail
NAME=netmaster-server-guard
REPO=nattgud/netmaster
APP=/opt/$NAME CONF=/etc/$NAME DATA=/var/lib/$NAME
UNIT=/etc/systemd/system/$NAME.service RULES=/etc/audit/rules.d/$NAME.rules
# The name before 1.1.0. An installation with it is moved to the new one.
OLD=vakt OLD_UNIT=/etc/systemd/system/vakt.service OLD_RULES=/etc/audit/rules.d/vakt.rules
FILES="agent.py $NAME.service $NAME.rules install.sh"
MODE=install CHANGING=0 BEFORE=none WHY=annat TMP=

die() { echo "$*" >&2; exit 1; }

load_rules() {
  if command -v augenrules >/dev/null; then augenrules --load >/dev/null 2>&1 || true; fi
}

# Always runs last. Takes an unfinished change back, and tells NetMaster why an update failed.
finish() {
  local rc=$?
  trap - EXIT; trap '' TERM INT HUP
  set +e
  [ "$CHANGING" = 1 ] && roll_back
  if [ "$MODE" = update ] && [ "$rc" != 0 ]; then printf '{"fel": "%s"}\n' "$WHY" > "$DATA/update.json"; fi
  [ -z "$TMP" ] || rm -rf "$TMP"
  exit "$rc"
}

roll_back() {
  systemctl stop $NAME 2>/dev/null
  if [ "$BEFORE" = none ]; then
    systemctl disable -q $NAME 2>/dev/null
    echo "It did not start. See: journalctl -u $NAME" >&2
    return
  fi
  echo "The new version did not start. Going back to the one before." >&2
  rm -rf "$APP"; rm -f "$UNIT" "$RULES"
  if [ "$BEFORE" = old ]; then
    systemctl disable -q $NAME 2>/dev/null
    cp -a "$TMP/before/app" /opt/$OLD; cp -a "$TMP/before/conf" /etc/$OLD
    cp -a "$TMP/before/unit" $OLD_UNIT
    [ ! -f "$TMP/before/rules" ] || cp -a "$TMP/before/rules" $OLD_RULES
    [ ! -f "$DATA/state.json" ] || cp -a "$DATA/state.json" /var/lib/$OLD/state.json
    rm -rf "$CONF" "$DATA"
    back=$OLD state=/var/lib/$OLD/state.json
  else
    cp -a "$TMP/before/app" "$APP"; cp -a "$TMP/before/unit" "$UNIT"
    [ ! -f "$TMP/before/rules" ] || cp -a "$TMP/before/rules" "$RULES"
    [ ! -f "$TMP/before/baseline.json" ] || cp -a "$TMP/before/baseline.json" "$DATA/baseline.json"
    back=$NAME state=$DATA/state.json
  fi
  # the stop was ours: no alert about it
  python3 - "$state" <<'PY'
import json, os, sys
p = sys.argv[1]
try:
    s = json.load(open(p))
    s["stopped"] = 0
    s.pop("updated", None)
    with os.fdopen(os.open(p + ".ny", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(s, f, ensure_ascii=False)
    os.replace(p + ".ny", p)
except (OSError, ValueError):
    pass
PY
  systemctl daemon-reload
  load_rules
  systemctl enable -q $back
  systemctl restart $back
}

# Whether it runs, answers, and has not been restarted since it was started.
runs() {
  systemctl is-active -q $NAME || return 1
  [ "$(systemctl show -p NRestarts $NAME | cut -d= -f2)" = 0 ] || return 1
  python3 - "$CONF/config.json" <<'PY'
import json, sys, urllib.error, urllib.request
port = json.load(open(sys.argv[1])).get("port", 8799)
try:
    urllib.request.urlopen("http://127.0.0.1:%d/server-guard/hamta" % port, timeout=10)
except urllib.error.HTTPError as e:
    sys.exit(e.code != 403)  # it answers, and refuses a stranger
sys.exit(1)
PY
}

version_of() { sed -n 's/^VERSION = "\([0-9.]*\)".*/\1/p' "$1" 2>/dev/null | head -1; }

remove() {
  systemctl disable --now $NAME 2>/dev/null || true
  systemctl disable --now $OLD 2>/dev/null || true
  rm -rf "$APP" "$CONF" "$DATA" /opt/$OLD /etc/$OLD /var/lib/$OLD
  rm -f "$UNIT" "$RULES" $OLD_UNIT $OLD_RULES
  systemctl daemon-reload
  load_rules
  echo "Server guard is removed. Also remove its part from your web server. The auditd package is left in place."
}

# Puts the files in $TMP: those beside this script, or else those on GitHub, all from the same commit.
fetch() {
  local here f ref src
  here="$(cd "$(dirname "${BASH_SOURCE[0]:-/nonexistent/x}")" 2>/dev/null && pwd || true)"
  if [ -n "$here" ] && [ "$here" != "$APP" ] && [ -f "$here/agent.py" ]; then
    for f in $FILES; do cp "$here/$f" "$TMP/$f"; done
  else
    ref="$(curl -fsSL --max-time 20 -H 'Accept: application/vnd.github.sha' "https://api.github.com/repos/$REPO/commits/main" || true)"
    [[ "$ref" =~ ^[0-9a-f]{40}$ ]] || ref=main
    src="${GUARD_SOURCE:-https://raw.githubusercontent.com/$REPO/$ref/modules/server_guard/server}"
    for f in $FILES; do curl -fsSL --max-time 60 "$src/$f" -o "$TMP/$f"; done
  fi
  bash -n "$TMP/install.sh"
  python3 -c 'import ast,sys; ast.parse(open(sys.argv[1], encoding="utf-8").read())' "$TMP/agent.py"
  [ -n "$(version_of "$TMP/agent.py")" ]
}

main() {
  [ "$(id -u)" = 0 ] || die "Run this as root (sudo)."
  if [ "${1:-}" = --remove ]; then remove; return; fi
  local fp="" new now line
  if [ "${1:-}" = --update ]; then
    MODE=update
    [ -f "$CONF/config.json" ] || die "Server guard is not installed here."
  elif [ -n "${1:-}" ] || { [ ! -f "$CONF/config.json" ] && [ ! -f /etc/$OLD/config.json ]; }; then
    fp="${1:-}"
    [[ "$fp" =~ ^[0-9a-f]{64}$ ]] || die "Usage: install.sh <fingerprint>. It is shown on the Server guard card in NetMaster."
  fi
  command -v systemctl >/dev/null && command -v python3 >/dev/null && [ -x /usr/bin/python3 ] || die "Server guard needs systemd and Python 3."
  python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || die "Server guard needs Python 3.9 or newer."

  TMP="$(mktemp -d)"
  trap finish EXIT; trap 'exit 1' TERM INT HUP
  WHY=hamta
  fetch
  WHY=annat
  new="$(version_of "$TMP/agent.py")" now="$(version_of "$APP/agent.py" || true)"
  if [ "$MODE" = update ]; then
    if [ "$new" = "$now" ] || [ "$(printf '%s\n' "$new" "$now" | sort -V | tail -1)" != "$new" ]; then
      WHY=ingen_ny; die "Version $now is the newest."
    fi
    if [ "$(cd "$(dirname "$0")" && pwd)" = "$APP" ]; then
      # the new version knows best how it is installed. It also tells NetMaster how it went.
      MODE=handed_over
      bash "$TMP/install.sh" --update
      return
    fi
  elif ! command -v auditctl >/dev/null && command -v apt-get >/dev/null; then
    # auditd tells which program changed a file. Server guard works without it.
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q auditd >/dev/null || echo "auditd could not be installed. Going on without it."
  fi

  # ---------- from here on, everything is taken back if something fails ----------
  mkdir "$TMP/before"  # only root can look into $TMP
  if [ -f "$APP/agent.py" ] && [ -f "$UNIT" ]; then
    BEFORE=new
    cp -a "$APP" "$TMP/before/app"; cp -a "$UNIT" "$TMP/before/unit"
    [ ! -f "$RULES" ] || cp -a "$RULES" "$TMP/before/rules"
  elif [ -f /opt/$OLD/vakt.py ] && [ -f $OLD_UNIT ] && [ -f /etc/$OLD/config.json ]; then
    BEFORE=old
    cp -a /opt/$OLD "$TMP/before/app"; cp -a /etc/$OLD "$TMP/before/conf"; cp -a $OLD_UNIT "$TMP/before/unit"
    [ ! -f $OLD_RULES ] || cp -a $OLD_RULES "$TMP/before/rules"
  fi
  WHY=start
  CHANGING=1
  install -d -m 700 "$APP" "$CONF" "$DATA"
  if [ "$BEFORE" = new ]; then
    systemctl stop $NAME
    [ ! -f "$DATA/baseline.json" ] || cp -a "$DATA/baseline.json" "$TMP/before/baseline.json"
  elif [ "$BEFORE" = old ]; then
    systemctl stop $OLD
    systemctl disable -q $OLD
    cp -a /etc/$OLD/. "$CONF/"
    [ ! -d /var/lib/$OLD ] || cp -a /var/lib/$OLD/. "$DATA/"
    rm -rf /opt/$OLD /etc/$OLD; rm -f $OLD_UNIT $OLD_RULES
  fi
  install -m 700 "$TMP/agent.py" "$TMP/install.sh" "$APP/"
  install -m 644 "$TMP/$NAME.service" "$UNIT"
  # Only where auditd really runs (it cannot in some containers): there is an alert when it is installed but stopped.
  if command -v auditctl >/dev/null && systemctl is-active -q auditd; then
    # auditd stops at the first rule whose folder does not exist, so those are left out
    while IFS= read -r line; do
      set -- $line
      [ "${1:-}" != -w ] || [ -d "$(dirname "$2")" ] || continue
      printf '%s\n' "$line"
    done < "$TMP/$NAME.rules" > "$TMP/rules"
    install -m 640 "$TMP/rules" "$RULES"
    load_rules
  fi
  if [ -n "$fp" ]; then
    python3 - "$fp" "$CONF/config.json" <<'PY'
import json, os, sys
p = sys.argv[2]
try:
    c = json.load(open(p))
except (OSError, ValueError):
    c = {}
c["nyckel_sha256"] = sys.argv[1]
with os.fdopen(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
    json.dump(c, f, indent=1)
PY
  fi
  systemctl daemon-reload
  systemctl enable -q $NAME
  if [ "$BEFORE" != none ]; then /usr/bin/python3 -I -S -B "$APP/agent.py" --uppdaterad; fi
  systemctl restart $NAME
  echo "Version $new is started. Checking for half a minute that it keeps running."
  sleep "${GUARD_WAIT:-25}"
  runs
  CHANGING=0
  # ---------- done ----------
  rm -rf /var/lib/$OLD
  rm -f "$DATA/update.json"

  if [ "$BEFORE" != none ]; then
    echo "Server guard $new is running. The address in NetMaster and your web server stay as they are."
    return
  fi
  cat <<TXT

Server guard $new is running. Two things are left:

1. Let your web server pass /server-guard/ on, over https. For nginx, inside the server { } block of a site with a certificate:

    location /server-guard/ {
        client_max_body_size 1k;
        access_log off;
        proxy_read_timeout 40s;
        proxy_buffering off;
        proxy_pass http://127.0.0.1:8799;
    }

   For Caddy:   reverse_proxy /server-guard/* 127.0.0.1:8799

2. In NetMaster, set the address of the Server guard module to   https://your-site/server-guard

See what counts as normal right now, and approve it when it looks right:
    sudo python3 $APP/agent.py --nulage
    sudo python3 $APP/agent.py --godkann
TXT
}
main "$@"
