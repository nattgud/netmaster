"""TP-Link router: system log, clients, traffic, settings check, pausing devices, Wi-Fi on/off and restart
(via tplinkrouterc6u). One more TP-Link, used as an access point, can be added for Wi-Fi on/off and restart.

Other modules may use wifi_control(), hold_off(), turn_on() and restart() to test and repair the Wi-Fi, and
wifi_settings(), tune() and restore() for channel, channel width and signal strength. What the router had before the
first change is kept in a file, so it can always be put back.
Wi-Fi that is turned off for a while is written to a file first, so it is turned on again even if NetMaster restarts."""
from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import re
import sys
import threading
import time
from pathlib import Path

from netmaster.sdk import Busy, ModuleBase


def _row_text(row) -> str:
    if isinstance(row, dict):
        # e.g. {"time", "type": "NAT", "level": "NOTICE", "content": "[12508] Virtual server ..."}
        content = next((str(row[k]) for k in ("content", "msg", "message", "log") if row.get(k)), None)
        if content is None:
            return " ".join(str(v) for v in row.values())
        content = re.sub(r"^\[\d+\]\s*", "", content)
        parts = [str(row[k]) for k in ("time", "level") if row.get(k)]
        prefix = f"{row['type']}: " if row.get("type") else ""
        return f"{' '.join(parts)} {prefix}{content}".strip()
    return str(row)


def _mac(m) -> str:
    return str(m).lower().replace("-", ":")


BANDS = {"2g": "2.4 GHz", "5g": "5 GHz"}
PERIODS = (("120", "for 2 minutes"), ("900", "for 15 minutes"), ("3600", "for 1 hour"), ("0", "until turned on"))
CONFIRM_S = 20
BUSY_S = 30             # between tries while someone is logged in to the router's web page
# what tune() may set, with the router's own names for it
TUNE = {"channel": ("channel", {"2g": {"auto", *map(str, range(1, 14))}, "5g": {"auto", *map(str, range(36, 65, 4)), *map(str, range(100, 145, 4)), "149", "153", "157", "161", "165"}}),
        "width": ("htmode", {b: {"auto", "20", "40", "80", "160"} for b in ("2g", "5g")}),
        "power": ("txpower", {b: {"low", "middle", "high"} for b in ("2g", "5g")})}
TUNE_WAIT_S = 20        # the router restarts its Wi-Fi after a change


class Module(ModuleBase):
    def __init__(self, ctx, settings, meta):
        super().__init__(ctx, settings, meta)
        self.seen: set[str] = set()
        self.first = True
        self.model: str | None = None
        self.public_ip: str | None = None
        self.audit: list[dict] | None = None
        self.audit_ts: float | None = None
        self.blocked: list[str] = []        # MACs paused in the router's access control
        self._fails = 0
        self._lock = threading.Lock()       # one login at a time (the router only allows one)
        self._radio_ts = 0.0
        self._ap_lock = threading.Lock()
        self.radio: dict[str, bool] = {}    # "main:2g" -> is it on
        self.radio_error: dict[str, str] = {}
        self.names: dict[str, str] = {}
        self.restarted: dict[str, float] = {}
        self.armed: dict[str, float] = {}   # buttons waiting for a second press
        self.radio_set: dict[str, dict] = {}    # "main:2g" -> network name, channel, width and power
        self.before_file = ctx.data_dir / "wifi_before.json"
        try:
            self.was = {k: dict(v) for k, v in json.loads(self.before_file.read_text("utf-8")).items()}
        except (OSError, ValueError, AttributeError, TypeError):
            self.was = {}                   # "main:2g" -> what tune() changed, as it was before the first change
        self.off_file = ctx.data_dir / "wifi_off.json"
        try:
            self.off_until = {k: float(t) for k, t in json.loads(self.off_file.read_text("utf-8")).items()}
        except (OSError, ValueError, AttributeError, TypeError):
            self.off_until = {}             # "main:2g" -> when to turn it on again

    @property
    def host(self) -> str | None:
        return (self.settings.get("host") or "").strip() or self.ctx.gateway

    # ---------- login ----------
    def _client(self, where: str = "main"):
        from tplinkrouterc6u import TplinkC1200Router, TplinkRouterProvider
        pre = "ap_" if where == "ap" else ""
        host = (self.settings.get("ap_host") or "").strip() if pre else self.host
        if not self.settings.get(pre + "password"):
            raise RuntimeError("No password set")
        # get_client logs in with this class by itself when no other fits: it must not log anyone out either
        TplinkC1200Router._get_login_data = staticmethod(lambda crypted: f"operation=login&password={crypted}")
        r = TplinkRouterProvider.get_client(f"http://{host}", self.settings[pre + "password"],
                                            self.settings.get(pre + "username") or "admin")
        # The library logs in with confirm=true, which logs out whoever is already logged in to the
        # router's web page. Without it the router refuses us instead, and we try again later.
        r._get_login_data = lambda crypted: f"operation=login&password={crypted}"
        if isinstance(r, TplinkC1200Router):
            return r                        # already logged in
        try:
            r.authorize()
        except Exception as e:
            if "conflict" in str(e).lower() or "logged" in str(e).lower():
                raise Busy("Paused: someone is logged in to the router's web page") from None
            raise
        return r

    @staticmethod
    def _logout(r) -> None:
        try:
            r.logout()
        except Exception:
            pass

    # ---------- settings check ----------
    def _audit(self, r) -> list[dict]:
        """Security check of the router's settings. Only what actually matters."""
        def get(path, op="read"):
            try:
                return r.request(path, f"operation={op}")
            except Exception:
                return None
        fw = get("admin/firmware?form=upgrade") or {}
        upd = get("admin/cloud_account?form=check_upgrade") or {}
        auto = get("admin/firmware?form=auto_upgrade") or {}
        remote = get("admin/administration?form=remote") or {}
        upnp = get("admin/upnp?form=enable") or {}
        dmz = get("admin/nat?form=dmz") or {}
        vs = get("admin/nat?form=vs", "load") or []
        if m := re.search(r"//([\d.]+)", str(remote.get("web_address", ""))):
            self.public_ip = m.group(1)

        def chk(id_, title, ok, detail):
            return {"id": id_, "title": title, "ok": ok, "detail": detail}
        newer = str(upd.get("update_number", "0")) not in ("0", "")
        out = [
            chk("firmware", "Firmware", not newer,
                f"{fw.get('firmware_version', '?')}. " + ("A newer version is available." if newer else "Up to date.")
                + f" Auto-update {'on' if auto.get('enable') == 'on' else 'off'}."),
            chk("remote", "Remote management", remote.get("enable") != "on",
                "On: the router admin page is reachable from the internet." if remote.get("enable") == "on" else "Off."),
            chk("upnp", "UPnP", upnp.get("enable") != "on",
                "On: any device can open ports to the internet by itself. Turn off unless a console or app needs it."
                if upnp.get("enable") == "on" else "Off."),
            chk("dmz", "DMZ", dmz.get("enable") != "on",
                f"On: every port is forwarded to {dmz.get('ipaddr')}." if dmz.get("enable") == "on" else "Off."),
        ]
        fwd = [f"{v.get('name')}: {v.get('external_port')} → {v.get('ipaddr')}:{v.get('internal_port')} ({v.get('protocol')})"
               for v in vs if isinstance(v, dict) and v.get("enable") == "on"]
        out.append(chk("forwards", "Port forwards", None, "; ".join(fwd) if fwd else "None."))
        for band, label in (("2g", "2.4 GHz"), ("5g", "5 GHz")):
            w = get(f"admin/wireless?form=wireless_{band}")
            if not w or w.get("enable") != "on":
                continue
            enc, ver = w.get("encryption"), w.get("psk_version")
            weak = enc in ("none", "wep") or ver == "wpa"
            name = {"rsn": "WPA2", "auto": "WPA/WPA2", "sae": "WPA3", "sae_transition": "WPA2/WPA3"}.get(ver, ver or enc)
            out.append(chk(f"wifi_{band}", f"Wi-Fi {label}", not weak,
                           "No password!" if enc == "none" else f"{name}." + (" Weak encryption." if weak else "")))
        return out

    def _apply_audit(self, checks: list[dict]) -> None:
        prev = {c["id"]: c["ok"] for c in (self.audit or [])}
        for c in checks:
            if c["ok"] is False and prev.get(c["id"]) is True:
                self.ctx.emit("security", "warning", f"Router setting changed: {c['title']}", c["detail"], self.host or "")
        self.audit, self.audit_ts = checks, time.time()

    # ---------- reading ----------
    def _fetch(self):
        with self._lock:
            r = self._client()
            try:
                if self.model is None:
                    try:
                        self.model = r.get_firmware().model
                    except Exception:
                        self.model = "unknown"
                rows = r.request("admin/syslog?form=log&operation=load", "operation=load")
                devs = list(getattr(r.get_status(), "devices", []) or [])
                try:
                    self.blocked = [_mac(b.macaddr) for b in r.get_blocked_devices()]
                except Exception:
                    pass
                if time.time() - self._radio_ts > 300:
                    self._read_radio(r, "main")
                audit = None
                if not self.audit_ts or time.time() - self.audit_ts > self.ctx.cfg.audit_interval_h * 3600:
                    audit = self._audit(r)
            finally:
                self._logout(r)
        return (rows if isinstance(rows, list) else []), devs, audit

    async def run(self) -> None:
        side = asyncio.create_task(self._keep_wifi())
        try:
            await self._read_loop()
        finally:
            side.cancel()

    async def _read_loop(self) -> None:
        interval = max(5.0, float(self.settings.get("interval_s") or 10))
        while True:
            if self.host and self.settings.get("password"):
                try:
                    rows, devs, audit = await self.ctx.to_thread(self._fetch)
                    self._handle(rows, devs)
                    if audit is not None:
                        self._apply_audit(audit)
                    self.ok()
                    self._fails = 0
                except Busy as e:
                    # Someone is logged in to the router's web page: a refused login does not disturb them, so try again soon.
                    self.last_error = str(e)
                    await self.ctx.sleep(max(0, BUSY_S - interval))
                except Exception as e:
                    self._fails += 1
                    self.error(e)
                    if self._fails == 3:
                        self.ctx.emit("system", "warning", "Cannot read the main router log", self.last_error, self.host or "")
            else:
                self.last_error = "Set the password in the module settings"
            await self.ctx.sleep(interval)

    def _handle(self, rows: list, devs: list) -> None:
        # The time of the last stored row survives restarts, so nothing is stored twice.
        db = self.ctx.db
        last = db.get_meta("router_log_last")
        never = last is None
        last = last or ""
        newest = last
        for row in reversed(rows):  # the router lists newest first
            t = str(row.get("time", "")) if isinstance(row, dict) else ""
            text = _row_text(row)
            h = hashlib.sha1(text.encode()).hexdigest()
            if (t and t < last) or h in self.seen:
                continue
            if t == last and self.first:
                self.seen.add(h)
                continue  # may already have been stored before the restart
            self.seen.add(h)
            # The very first time: store the history without alerts.
            self.ctx.add_log(text, self.host, alarm=not never)
            newest = max(newest, t)
        if newest != last:
            db.set_meta("router_log_last", newest)
        if len(self.seen) > 5000:
            self.seen = set(list(self.seen)[-2000:])
        self.first = False
        clients = []
        for d in devs:
            conn = getattr(d, "type", None)
            clients.append({
                "ip": str(getattr(d, "ipaddr", "") or ""), "mac": str(getattr(d, "macaddr", "") or ""),
                "hostname": getattr(d, "hostname", None),
                "down": getattr(d, "down_speed", None), "up": getattr(d, "up_speed", None),
                "usage": getattr(d, "traffic_usage", None), "signal": getattr(d, "signal", None),
                "online_s": getattr(d, "online_time", None), "ssid": getattr(d, "ssid", None),
                "conn": getattr(conn, "value", None) or (str(conn) if conn else None),
            })
        self.ctx.report_clients(clients)

    # ---------- pausing a device ----------
    def block(self, mac: str, on: bool, name: str = "") -> list[str]:
        """Pauses (or resumes) a device's internet with the router's access control (blacklist)."""
        with self._lock:
            r = self._client()
            try:
                if on:
                    ac = r.get_access_control()
                    if ac.enable and ac.mode == "whitelist":
                        raise RuntimeError("The router's access control is in whitelist mode; change it to blacklist first.")
                    if not ac.enable:
                        r.set_access_control(enable=True, mode="blacklist")
                    r.block_device(mac, name)
                else:
                    r.unblock_device(mac)
                self.blocked = [_mac(b.macaddr) for b in r.get_blocked_devices()]
            finally:
                self._logout(r)
        return self.blocked

    # ---------- Wi-Fi on and off, and restart ----------
    def _targets(self) -> dict[str, str]:
        out = {}
        if self.host and self.settings.get("password"):
            out["main"] = self.model if self.model and self.model != "unknown" else "Main router"
        if (self.settings.get("ap_host") or "").strip() and self.settings.get("ap_password"):
            out["ap"] = self.names.get("ap") or "Access point"
        return out

    def _read_radio(self, r, where: str) -> None:
        from tplinkrouterc6u import Connection
        if where == "main":
            self._radio_ts = time.time()
        for band, conn in (("2g", Connection.HOST_2G), ("5g", Connection.HOST_5G)):
            try:
                on = r.get_wifi(conn).enable
            except Exception:
                continue                    # this model has no such band, or cannot be controlled
            if on is not None and self.radio.get(f"{where}:{band}") != on:
                self.radio[f"{where}:{band}"] = on
                self.panel_rev += 1
            try:
                got = self._details(r, band)
            except Exception:
                got = None
            if got and got != self.radio_set.get(f"{where}:{band}"):
                self.radio_set[f"{where}:{band}"] = got
                self.panel_rev += 1

    @staticmethod
    def _details(r, band: str) -> dict | None:
        """Channel and so on, for the models where the library can also change them. Never the password."""
        if "channel" not in inspect.signature(r.set_wifi).parameters:
            return None
        form = f"wireless_{band}"
        data = r.request(f"admin/wireless?form={form}", "operation=read")
        if not isinstance(data, dict):
            return None

        def get(key):
            v = data.get(f"{form}_{key}", data.get(key))
            return None if v in (None, "") else str(v)
        ch, now = get("channel"), get("current_channel")
        if ch is None:
            return None
        return {"ssid": get("ssid"), "hidden": get("hidden"), "encryption": get("encryption"), "channel": ch,
                "now": int(ch) if ch.isdigit() else int(now) if (now or "").isdigit() and now != "0" else None,
                "width": get("htmode"), "power": get("txpower")}

    def _with(self, where: str, work):
        """Logs in, does the work and logs out. Raises Busy when someone else is logged in."""
        with self._ap_lock if where == "ap" else self._lock:
            r = self._client(where)
            try:
                return work(r)
            finally:
                self._logout(r)

    def reach(self) -> None:
        """Tries the router right now, so nobody has to wait for the next round after logging out. Blocking."""
        self._with("main", lambda r: self._read_radio(r, "main"))
        self.last_error = None
        self.panel_rev += 1

    def _read_ap(self) -> None:
        def work(r):
            if "ap" not in self.names:
                try:
                    self.names["ap"] = r.get_firmware().model
                except Exception:
                    pass
            self._read_radio(r, "ap")
        self._with("ap", work)

    def _set_radio(self, key: str, on: bool) -> None:
        from tplinkrouterc6u import Connection
        where, band = key.split(":")
        conn = Connection.HOST_2G if band == "2g" else Connection.HOST_5G

        def work(r):
            if r.get_wifi(conn).enable != on:
                r.set_wifi(conn, enable=on)
                if r.get_wifi(conn).enable != on:
                    raise RuntimeError("The router did not change the Wi-Fi")
            self.radio[key] = on
        try:
            self._with(where, work)
        finally:
            self.panel_rev += 1

    def _save_off(self) -> None:
        self.off_file.write_text(json.dumps(self.off_until), "utf-8")
        self.panel_rev += 1

    def _own_wifi(self) -> bool:
        """Is NetMaster's computer itself on Wi-Fi? Then it could not turn the Wi-Fi on again."""
        ip = self.ctx.local_ip
        mac = next((m for m, d in self.ctx.devices().items() if ip and d.get("ip") == ip), "")
        if str((self.ctx.traffic(mac) or {}).get("conn") or "").startswith(("host_", "guest_", "iot_")):
            return True
        if sys.platform.startswith("linux"):
            try:
                for line in Path("/proc/net/route").read_text().splitlines()[1:]:
                    f = line.split()
                    if f[1] == "00000000":
                        return Path(f"/sys/class/net/{f[0]}/wireless").exists()
            except (OSError, IndexError):
                pass
        return False

    def wifi_control(self) -> list[dict]:
        """The routers this module can control: [{"where", "name", "host", "bands": [those that are on]}]."""
        own = self._own_wifi()
        return [{"where": w, "name": n, "host": self.host if w == "main" else self.settings["ap_host"].strip(),
                 "bands": [] if own else [b for b in BANDS if self.radio.get(f"{w}:{b}")]} for w, n in self._targets().items()]

    def wifi_settings(self) -> list[dict]:
        """The bands that are on and can be tuned: [{"where", "band", "name", "host", "ssid", "channel" ("auto" or a number
        as text), "now" (the channel in use, if known), "width", "power", "changed"}]."""
        t = self._targets()
        return [{"where": w, "band": b, "name": t[w], "host": self.host if w == "main" else self.settings["ap_host"].strip(),
                 "changed": k in self.was, **{x: d[x] for x in ("ssid", "channel", "now", "width", "power")}}
                for k, d in self.radio_set.items() for w, _, b in [k.partition(":")] if w in t and self.radio.get(k)]

    def tune(self, where: str, band: str, **change: str) -> None:
        """Changes channel, width or power, and checks that the router took it and kept everything else. Blocking."""
        for k, v in change.items():
            if k not in TUNE or v not in TUNE[k][1].get(band, ()):
                raise ValueError("The router cannot be set like that")
        self._tune(where, band, change, keep=True)

    def restore(self, where: str, band: str) -> None:
        """Puts back what the router had before the first change. Blocking."""
        key = f"{where}:{band}"
        if key in self.was:
            self._tune(where, band, self.was[key], keep=False)
            del self.was[key]
            self._save_was()

    def _save_was(self) -> None:
        self.before_file.write_text(json.dumps(self.was), "utf-8")
        self.panel_rev += 1

    def _tune(self, where: str, band: str, change: dict, keep: bool) -> None:
        from tplinkrouterc6u import Connection
        key = f"{where}:{band}"
        if where not in self._targets() or band not in BANDS:
            raise ValueError("NetMaster cannot control that router")
        if self._own_wifi():
            raise ValueError("NetMaster's own computer uses Wi-Fi, so it could lose contact in the middle. Connect it with a cable first.")
        conn = Connection.HOST_2G if band == "2g" else Connection.HOST_5G

        def write(r, values: dict) -> None:
            r.set_wifi(conn, **{TUNE[k][0]: v for k, v in values.items()})

        def took(r, want: dict) -> bool:
            end = time.monotonic() + TUNE_WAIT_S
            while True:
                try:
                    got = self._details(r, band)
                    if got:
                        self.radio_set[key] = got
                        if all(got[k] == v for k, v in want.items()):
                            return True
                except Exception:           # it does not answer while the Wi-Fi restarts
                    pass
                if time.monotonic() > end:
                    return False
                time.sleep(2)

        def work(r):
            old = self._details(r, band)
            if not old:
                raise ValueError("NetMaster cannot change this on that router")
            same = {k: old[k] for k in ("ssid", "hidden", "encryption")}
            todo = {k: v for k, v in change.items() if old[k] is not None and old[k] != v}
            if not todo:
                return
            had = dict(self.was.get(key) or {})
            if keep:                        # written first, so a crash cannot lose it
                self.was[key] = {**{k: old[k] for k in todo}, **had}
                self._save_was()
            try:
                write(r, todo)
                good = took(r, {**same, **todo})
            except Exception as e:
                self.ctx.log.warning("tune %s: %s", key, e)
                good = took(r, {**same, **todo})
            if good:
                return
            try:
                write(r, {k: old[k] for k in todo})
                back = took(r, {**same, **{k: old[k] for k in todo}})
            except Exception:
                back = False
            if not back:
                raise RuntimeError("The router did not accept the change, and it is not certain that everything is as before. Check its Wi-Fi settings.")
            if keep:
                self.was.pop(key)
                if had:
                    self.was[key] = had
                self._save_was()
            raise RuntimeError("The router did not accept the change, so it is as before")
        try:
            self._with(where, work)
        finally:
            self.panel_rev += 1

    def hold_off(self, where: str, band: str, seconds: float) -> None:
        """Turns a band off; it is turned on again after that time, whatever happens. seconds 0: stays off. Blocking."""
        key = f"{where}:{band}"
        if where not in self._targets() or band not in BANDS:
            raise ValueError("NetMaster cannot control that router")
        if self._own_wifi():
            raise ValueError("NetMaster's own computer uses Wi-Fi, so it could not turn it on again. Connect it with a cable first.")
        if seconds:
            self.off_until[key] = time.time() + seconds
            self._save_off()                # before it goes off, so a crash cannot leave it off
        elif self.off_until.pop(key, None):
            self._save_off()
        self._set_radio(key, False)

    def turn_on(self, where: str, band: str) -> None:
        """Turns a band on. If it fails, it is tried again until it works. Blocking."""
        key = f"{where}:{band}"
        self.off_until[key] = time.time()
        self._set_radio(key, True)
        self.off_until.pop(key, None)
        self.radio_error.pop(key, None)
        self._save_off()

    def restart(self, where: str) -> None:
        """Restarts the router. Blocking."""
        if where not in self._targets():
            raise ValueError("NetMaster cannot control that router")
        with self._ap_lock if where == "ap" else self._lock:
            r = self._client(where)
            try:
                r.reboot()                  # no logout: it is already going down
            except OSError:                 # so the answer may be lost
                pass

    async def _keep_wifi(self) -> None:
        """Turns Wi-Fi on again when its time is up, and reads the access point now and then."""
        fails: dict[str, int] = {}
        ap_next = 0.0
        while True:
            for key in [k for k, t in self.off_until.items() if t <= time.time()]:
                where, band = key.split(":")
                if where not in self._targets():
                    continue
                try:
                    await self.ctx.to_thread(self.turn_on, where, band)
                    fails.pop(key, None)
                except Exception as e:
                    fails[key] = fails.get(key, 0) + 1
                    self.radio_error[key] = str(e) or type(e).__name__
                    self.panel_rev += 1
                    if fails[key] == 6:
                        self.ctx.emit("system", "warning", "Could not turn the Wi-Fi on again", f"{self._label(key)}: {self.radio_error[key]}", self.host or "")
            if "ap" in self._targets() and time.time() > ap_next:
                ap_next = time.time() + 900
                try:
                    await self.ctx.to_thread(self._read_ap)
                    self.radio_error.pop("ap", None)
                except Exception as e:
                    self.radio_error["ap"] = str(e) or type(e).__name__
                    self.panel_rev += 1
            await self.ctx.sleep(10 if fails else 2)

    def _label(self, key: str) -> str:
        where, band = key.split(":")
        return f"{self._targets().get(where, where)} {BANDS[band]}"

    def _button(self, aid: str, value: str, label: str, sure: str) -> dict:
        armed = time.time() - self.armed.get(f"{aid}/{value}", 0) < CONFIRM_S
        return {"id": aid, "value": value, "label": sure if armed else label, **({"style": "danger"} if armed else {})}

    def panel(self) -> dict | None:
        targets = self._targets()
        if not targets:
            return None
        rows = []
        for where, name in targets.items():
            for band in BANDS:
                key = f"{where}:{band}"
                on, until = self.radio.get(key), self.off_until.get(key)
                if on is None:
                    continue
                value = "on" if on else "off"
                if on and (ch := (self.radio_set.get(key) or {}).get("now")):
                    value += f" · channel {ch}"
                if not on and until:
                    value += " · " + ("turning on now" if until <= time.time() else f"turns on by itself at {time.strftime('%H:%M:%S', time.localtime(until))}")
                if not on and key in self.radio_error:
                    value += f" · {self.radio_error[key]}"
                act = {"id": "wifi_off", "label": "Turn off", "options": [{"value": f"{key}:{s}", "label": t} for s, t in PERIODS]} if on else \
                    {"id": "wifi_on", "value": key, "label": "Turn on now", "style": "primary"}
                rows.append({"label": self._label(key), "value": value, "state": "up" if on else "degraded", "actions": [act]})
            err = self.radio_error.get(where)
            rows.append({"label": name, "value": "restarting, back in about two minutes" if time.time() - self.restarted.get(where, 0) < 120 else err or ("main router" if where == "main" else "access point"), "state": "down" if err else "",
                         "actions": [self._button("restart", where, "Restart", "Yes, restart it")]})
        return {"panels": [{"id": "wifi-control", "tab": "tools", "title": "Wi-Fi on and off", "rows": rows,
                            "note": "Devices on a Wi-Fi that is turned off lose contact until it is on again. A restart takes about two minutes, and the main router takes the internet with it."}]}

    async def action(self, action_id: str, value: str | None = None) -> str:
        v = value or ""
        if action_id == "wifi_off":
            where, band, secs = (v.split(":") + ["", ""])[:3]
            if secs not in [p[0] for p in PERIODS]:
                raise ValueError("Choose how long")
            await self.ctx.to_thread(self.hold_off, where, band, int(secs))
            return " "                      # the row shows it
        if action_id == "wifi_on":
            where, _, band = v.partition(":")
            if where not in self._targets() or band not in BANDS:
                raise ValueError("NetMaster cannot control that router")
            await self.ctx.to_thread(self.turn_on, where, band)
            return " "
        if action_id == "restart":
            k = f"restart/{v}"
            if time.time() - self.armed.get(k, 0) > CONFIRM_S:
                self.armed[k] = time.time()
                self.panel_rev += 1
                return " "
            self.armed.pop(k, None)
            await self.ctx.to_thread(self.restart, v)
            self.restarted[v] = time.time()
            self.panel_rev += 1
            return " "
        raise ValueError("This module has no such action")

    def status(self) -> dict:
        return {"host": self.host, "name": self.model if self.model and self.model != "unknown" else None,
                "model": self.model, "log_lines": len(self.seen)}
