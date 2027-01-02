"""TP-Link router: system log, clients, traffic, settings check, pausing devices, Wi-Fi on/off and restart
(via tplinkrouterc6u). NetMaster runs the module once for each TP-Link router and access point in its list, so one
that is busy or turned off never holds up the others.

Other modules may use wifi_control(), hold_off(), turn_on() and restart() to test and repair the Wi-Fi, and
wifi_settings(), tune() and restore() for channel, channel width and signal strength. What the router had before the
first change is kept in a file, so it can always be put back.
Wi-Fi that is turned off for a while is written to a file first, so it is turned on again even if NetMaster restarts."""
from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import inspect
import json
import math
import re
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlencode

from netmaster.sdk import Busy, ModuleBase


def _sibling(name: str):
    spec = importlib.util.spec_from_file_location(f"{__name__}_{name}", Path(__file__).with_name(f"{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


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


BANDS = {"2g": "2.4 GHz", "5g": "5 GHz", "5g_2": "5 GHz (second)", "6g": "6 GHz"}
LINK = ("does not hear the router", "weak signal from the router", "medium signal from the router", "good signal from the router")
ALWAYS = ("2g", "5g")   # shown even when the router does not answer about them; the others only where they exist
PERIODS = (("120", "for 2 minutes"), ("900", "for 15 minutes"), ("3600", "for 1 hour"), ("0", "until turned on"))
CONFIRM_S = 20
MORE_EVERY_S = 3600      # how often the less common settings are read
REBOOT_S = 240          # a setting that makes the router restart may take this long
AP_EVERY_S = 60         # an access point is not read more often than this: the traffic is measured in the main router
WIFI = ("host_", "guest_", "iot_", "mlo_")
BUSY_S = 30             # between tries while someone is logged in to the router's web page
ON = {"on", "off"}
CH5 = {"auto", *map(str, range(36, 65, 4)), *map(str, range(100, 145, 4)), "149", "153", "157", "161", "165"}
# What tune() may set: name -> (the router's forms to look in, its names for it, the values allowed). "{b}" is the band;
# without it the setting is for the whole router, band "all". A setting only counts as there when the router itself
# answers with it, so nothing is ever sent to a router that does not have it.
RADIO, SYS, EXTRA = "wireless_{b}", "syspara_{b}", "wireless_addition_setting"
TUNE = {
    "channel": ((RADIO,), ("channel",), {"2g": {"auto", *map(str, range(1, 14))}, "5g": CH5, "5g_2": CH5}),
    "width": ((RADIO,), ("htmode",), {"auto", "20", "40", "80", "160"}),
    "power": ((RADIO,), ("txpower",), {"low", "middle", "high"}),
    "mu_mimo": ((RADIO,), ("mu_mimo", "mumimo"), ON),
    "airtime": ((RADIO, SYS), ("airtime_fairness",), ON),
    "wmm": ((SYS,), ("wmm",), ON),
    "shortgi": ((SYS,), ("shortgi",), ON),
    "beacon": ((SYS,), ("beacon_int",), {"100"}),
    "dtim": ((SYS,), ("dtim_period",), {"1", "2", "3"}),
    "rts": ((SYS,), ("rts",), {"2346", "2347"}),
    "frag": ((SYS,), ("frag",), {"2346"}),
    "all_wmm": ((EXTRA,), ("wmm",), ON),
    "all_shortgi": ((EXTRA,), ("shortgi",), ON),
    "all_airtime": ((EXTRA,), ("airtime_fairness",), ON),
    "all_beacon": ((EXTRA,), ("beacon_int",), {"100"}),
    "all_dtim": ((EXTRA,), ("dtim_period",), {"1", "2", "3"}),
    "all_rts": ((EXTRA,), ("rts",), {"2346", "2347"}),
    "all_frag": ((EXTRA,), ("frag",), {"2346"}),
    "zerowait": ((EXTRA,), ("zerowait_dfs",), ON),
    "ofdma": (("ofdma",), ("enable",), ON),
    "ofdma_mimo": (("ofdma_mimo",), ("setting",), {"all", "ofdma_only", "disabled"}),
    "twt": (("twt",), ("enable",), ON),
    "smart": (("smart_connect",), ("smart_enable", "enable"), set()),       # read only: it renames networks
    "boost": (("nat?form=setting",), ("boost_enable",), ON),
}
# the router's other word for what was asked is no mistake
VOLATILE = re.compile(r"current|status|time|bssid|survey|list")
# How models want a radio's settings: (operation, names with "wireless_2g_" in front, everything in the form or only what
# changes). The routers' own pages send the whole form. A name that a router does not know is ignored without an error.
WAYS = (("write", False, False), ("write", False, True), ("write", True, False), ("write", True, True), ("write_spf", True, False), ("write_spf", True, True))
# what the routers' own pages send of a radio's form
PAGE = re.compile(r"enable|ssid|hidden|encryption|psk_\w+|wpa_\w+|server|port|wep_\w+|hwmode|htmode|channel|txpower|mu_?mimo|airtime_fairness")
KEEP = ("enable", "ssid", "hidden", "encryption", "psk_version", "psk_cipher", "psk_key")     # must stay as it is when something else is changed
RADAR = {*map(str, range(52, 65, 4)), *map(str, range(100, 145, 4))}      # a router may refuse these and take the others
FORGET_S = 30 * 86400   # a router that did not take a setting is asked again after this long: it may have new software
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
        self.load: list[tuple] = []         # the latest readings: (when, processor, memory), 0 to 1, as the router says itself
        self.radio: dict[str, bool] = {}    # "2g" -> is it on
        self.radio_error: dict[str, str] = {}
        self.restarted = 0.0
        self.extender = False       # a range extender: it follows its router, so its Wi-Fi is only shown
        self.refused = ""           # the password it did not accept: not tried again, or it locks everybody out
        self.link: dict[str, int] = {}      # band -> how well the extender hears the router, 0 to 3
        self.armed: dict[str, float] = {}   # buttons waiting for a second press
        self.radio_set: dict[str, dict] = {}    # "2g" -> network name, channel, width, power and so on; "all"
        self.band_error: dict[str, str] = {}    # "5g" -> why the router did not tell about that band
        self.absent: set[str] = set()       # "6g", a form: what this router does not have, so it is asked once
        self.more_ts = 0.0
        self.mesh = _sibling("mesh").Mesh(self)
        self.was: dict[str, dict] = self._saved("wifi_before.json", dict)   # "2g" -> what tune() changed, as it was before the first change
        self.can: dict[str, dict] = self._saved("can_set.json", dict)       # "2g/channel" -> how this router takes it, or that it does not
        self.off_until: dict[str, float] = self._saved("wifi_off.json", float)  # "2g" -> when to turn it on again

    def _saved(self, name: str, kind) -> dict:
        """What was kept in a file. Before NetMaster 0.4.0 one file had both routers: "main:2g" and "ap:2g"."""
        old = ("main" if self.ctx.device == "1" else self.ctx.device) + ":"
        for folder in dict.fromkeys((self.ctx.data_dir, self.ctx.module_dir)):
            try:
                data = json.loads((folder / name).read_text("utf-8"))
                got = {k.removeprefix(old): kind(v) for k, v in data.items() if k.startswith(old) or ":" not in k and folder == self.ctx.data_dir}
            except (OSError, ValueError, AttributeError, TypeError):
                continue
            if folder != self.ctx.data_dir and got:
                self._save(name, got)       # now, before the first router writes a new file without them
            return got
        return {}

    def _save(self, name: str, data: dict) -> None:
        (self.ctx.data_dir / name).write_text(json.dumps(data), "utf-8")
        self.panel_rev += 1

    @property
    def host(self) -> str | None:
        return (self.settings.get("host") or "").strip() or self.ctx.gateway

    @property
    def main(self) -> bool:
        """Is this the main router? It alone knows the traffic and every device. The others tell who uses their Wi-Fi."""
        gw = self.ctx.gateway
        return not gw or self.host == gw or self.ctx.device == "1" and not any(m.host == gw for m in self.ctx.siblings())

    @property
    def ready(self) -> bool:
        return bool(self.host and self.settings.get("password"))

    @property
    def name(self) -> str:
        """The user's own name for it, else the model."""
        name = self.ctx.device_name
        return ("Main router" if self.main else "Range extender" if self.extender else "Access point") if name == self.host else name

    # ---------- login ----------
    def _client(self):
        from tplinkrouterc6u import TplinkC1200Router, TplinkRouterProvider
        if not self.settings.get("password"):
            raise RuntimeError("No password set")
        if self.extender:
            return self._extender_client()
        # get_client logs in with this class by itself when no other fits: it must not log anyone out either
        TplinkC1200Router._get_login_data = staticmethod(lambda crypted: f"operation=login&password={crypted}")
        try:
            r = TplinkRouterProvider.get_client(f"http://{self.host}", self.settings["password"], self.settings.get("username") or "admin")
        except Exception:
            self.extender = not self.main and _sibling("extender").Extender(f"http://{self.host}", "", 8).there()
            if not self.extender:
                raise
            return self._extender_client()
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

    def _extender_client(self):
        ex, password = _sibling("extender"), self.settings["password"]
        if self.refused == password:
            raise RuntimeError("The range extender does not accept the password")
        r = ex.Extender(f"http://{self.host}", password)
        try:
            r.authorize()
        except ex.WrongPassword:
            self.refused = password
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
        if self.main and (m := re.search(r"//([\d.]+)", str(remote.get("web_address", "")))):
            self.public_ip = m.group(1)

        def chk(id_, title, ok, detail):
            return {"id": id_, "title": title, "ok": ok, "detail": detail}
        newer = str(upd.get("update_number", "0")) not in ("0", "")
        out = [chk("firmware", "Firmware", not newer,
                   f"{fw.get('firmware_version', '?')}. " + ("A newer version is available." if newer else "Up to date.")
                   + f" Auto-update {'on' if auto.get('enable') == 'on' else 'off'}.")] if fw or self.main else []
        out += [
            chk("remote", "Remote management", remote.get("enable") != "on",
                "On: the router admin page is reachable from the internet." if remote.get("enable") == "on" else "Off."),
            chk("upnp", "UPnP", upnp.get("enable") != "on",
                "On: any device can open ports to the internet by itself. Turn off unless a console or app needs it."
                if upnp.get("enable") == "on" else "Off."),
            chk("dmz", "DMZ", dmz.get("enable") != "on",
                f"On: every port is forwarded to {dmz.get('ipaddr')}." if dmz.get("enable") == "on" else "Off."),
        ] if self.main else []              # an access point lets nothing in from the internet
        fwd = [f"{v.get('name')}: {v.get('external_port')} → {v.get('ipaddr')}:{v.get('internal_port')} ({v.get('protocol')})"
               for v in vs if isinstance(v, dict) and v.get("enable") == "on"]
        if self.main:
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
        def work(r):
            main, rows, audit = self.main, [], None
            if self.model is None:
                try:
                    self.model = r.get_firmware().model
                except Exception:
                    self.model = "unknown"
            try:
                rows = r.request("admin/syslog?form=log&operation=load", "operation=load")
            except Exception as e:
                if main:
                    raise
                self.ctx.log.debug("log: %s", e)        # some keep no log as an access point
            st = r.get_status()
            devs = list(getattr(st, "devices", []) or [])
            if self.extender and self.link != r.link:
                self.link = r.link
                self.panel_rev += 1
            if isinstance(cpu := getattr(st, "cpu_usage", None), (int, float)):
                self.load = [*self.load[-2:], (time.time(), cpu, getattr(st, "mem_usage", None))]
            if main:
                try:
                    self.blocked = [_mac(b.macaddr) for b in r.get_blocked_devices()]
                except Exception:
                    pass
            if time.time() - self._radio_ts > (300 if main else 900):
                self._read_radio(r)
                self.mesh.read(r)
            if not self.audit_ts or time.time() - self.audit_ts > self.ctx.cfg.audit_interval_h * 3600:
                audit = self._audit(r)
            return (rows if isinstance(rows, list) else []), devs, audit
        return self._with(work)

    async def run(self) -> None:
        side = asyncio.create_task(self._keep_wifi())
        try:
            await self._read_loop()
        finally:
            side.cancel()
            self.mesh.stop()

    async def _read_loop(self) -> None:
        while True:
            interval = max(5.0 if self.main else AP_EVERY_S, float(self.settings.get("interval_s") or 10))
            before = self.last_error
            if self.ready:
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
                    self._fails = self._fails + 1 if not self.ctx.expected(self.host) else min(self._fails, 2)
                    self.error(e)
                    if self._fails == 3 and self.main:
                        self.ctx.emit("system", "warning", "Cannot read the main router log", self.last_error, self.host or "")
            else:
                self.last_error = "Set the password in the module settings"
            if self.last_error != before:
                self.panel_rev += 1         # its row tells
            await self.ctx.sleep(interval)

    def _handle(self, rows: list, devs: list) -> None:
        # The time of the last stored row survives restarts, so nothing is stored twice.
        db = self.ctx.db
        last = db.get_meta(self.ctx.meta_key("router_log_last"))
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
            db.set_meta(self.ctx.meta_key("router_log_last"), newest)
        if len(self.seen) > 5000:
            self.seen = set(list(self.seen)[-2000:])
        self.first = False
        clients = self._clients(devs, self.host)
        if self.extender:
            # The rest of the network sees a device behind it with another MAC address, where only the last half is its own
            seen = {m[9:]: m for m in self.ctx.devices() if m[1:2] in "26ae"}
            clients = [{**c, "ip": "" if c["ip"] == "0.0.0.0" else c["ip"], "mac": seen.get(_mac(c["mac"])[9:], c["mac"])} for c in clients]
        if not self.main:
            # Only who uses its own Wi-Fi: for everything else it knows, the main router has the better answer.
            clients = [{**c, "conn": None, "down": None, "up": None, "usage": None} for c in clients if c["ap_conn"]]
        self.ctx.access_point_read(self.host)
        if clients or not self.main:
            self.ctx.report_clients(clients)

    @staticmethod
    def _clients(devs: list, host: str) -> list[dict]:
        out = []
        for d in devs:
            conn = getattr(d, "type", None)
            conn = getattr(conn, "value", None) or (str(conn) if conn else None)
            air = bool(conn) and conn.startswith(WIFI)
            out.append({
                "ip": str(getattr(d, "ipaddr", "") or ""), "mac": str(getattr(d, "macaddr", "") or ""),
                "hostname": getattr(d, "hostname", None),
                "down": getattr(d, "down_speed", None), "up": getattr(d, "up_speed", None),
                "usage": getattr(d, "traffic_usage", None), "signal": getattr(d, "signal", None),
                "online_s": getattr(d, "online_time", None), "ssid": getattr(d, "ssid", None),
                "conn": conn, "ap": getattr(d, "ap_name", None) if air else None,
                "ap_ip": host if air else None, "ap_conn": conn if air else None,
            })
        return out

    # ---------- pausing a device ----------
    def block(self, mac: str, on: bool, name: str = "") -> list[str]:
        """Pauses (or resumes) a device's internet with the router's access control (blacklist)."""
        def work(r):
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
            if on and not ((ac := r.get_access_control()).enable and ac.mode == "blacklist"):
                raise RuntimeError("The router did not turn on its access control, so the device is not blocked")
        self._with(work)
        return self.blocked

    # ---------- Wi-Fi on and off, and restart ----------
    def _read_radio(self, r) -> None:
        """Is each band on, and how is it set. A band that the router does not tell about is shown with the reason."""
        self._radio_ts = time.time()
        for band in BANDS:
            if band in self.absent:
                continue
            on, why = self._is_on(r, band)
            if on is None:
                if band not in ALWAYS:
                    self.absent.add(band)
                elif self.band_error.get(band) != why:
                    self.band_error[band] = why
                    self.ctx.log.warning("%s: %s", band, why)
                    self.panel_rev += 1
                continue
            if self.band_error.pop(band, None) or self.radio.get(band) != on:
                self.radio[band] = on
                self.panel_rev += 1
            try:
                got = self._details(r, band)
            except Exception:
                got = None
            if got:
                self._keep(band, got)
        if time.time() - self.more_ts > MORE_EVERY_S:
            self.more_ts = time.time()
            for band in [b for b in BANDS if b in self.radio_set] + ["all"]:
                try:
                    if more := self._more(r, band):
                        self._keep(band, more)
                except Exception as e:
                    self.ctx.log.info("more settings %s: %s", band, e)

    def _keep(self, key: str, got: dict) -> None:
        new = {**self.radio_set.get(key, {}), **got}
        if new != self.radio_set.get(key):
            self.radio_set[key] = new
            self.panel_rev += 1

    @staticmethod
    def _conn(band: str):
        from tplinkrouterc6u import Connection
        return getattr(Connection, f"HOST_{band.upper()}", None)

    def _is_on(self, r, band: str) -> tuple[bool | None, str]:
        """(on, why it is not known). Asks in the ways different models understand, one after the other."""
        why, form, conn = "", f"wireless_{band}", self._conn(band)

        def lib():
            return r.get_wifi(conn).enable if conn else None

        def ask(op: str):
            d = r.request(f"admin/wireless?form={form}", f"operation={op}")
            v = d.get(f"{form}_enable", d.get("enable")) if isinstance(d, dict) else None
            return {"on": True, "off": False, True: True, False: False, "1": True, "0": False}.get(v)

        def status():
            return getattr(r.get_status(), f"wifi_{band}_enable", None)
        for way in (lib, lambda: ask("read"), lambda: ask("read_spf"), *((status,) if band in ALWAYS else ())):
            try:
                if (on := way()) is not None:
                    return bool(on), ""
            except Exception as e:
                why = why or str(e).split(" - Response")[0].split("; Request")[0][:160]
        return None, why or "The router did not say"

    @staticmethod
    def _path(form: str) -> str:
        return f"admin/{form}" if "?" in form else f"admin/wireless?form={form}"

    def _read_form(self, r, form: str) -> dict | None:
        d = r.request(self._path(form), "operation=read")
        return {k.removeprefix(f"{form}_"): v for k, v in d.items()} if isinstance(d, dict) else None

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
        out = {"ssid": get("ssid"), "hidden": get("hidden"), "encryption": get("encryption"), "channel": ch,
               "now": int(ch) if ch.isdigit() else int(now) if (now or "").isdigit() and now != "0" else None,
               "width": get("htmode"), "power": get("txpower")}
        for name in ("mu_mimo", "airtime"):
            if v := next((x for k in TUNE[name][1] if (x := get(k)) in ON), None):
                out[name] = v
        return out

    def _more(self, r, band: str) -> dict:
        """The less common settings that this router has, for a band or ("all") for the whole router."""
        if "channel" not in inspect.signature(r.set_wifi).parameters:
            return {}                       # the library cannot change settings on this model
        out, forms = {}, {}
        for name, (where_to_look, keys, _) in TUNE.items():
            if name in ("channel", "width", "power") or ("{b}" in where_to_look[0]) != (band != "all"):
                continue
            for form in (f.replace("{b}", band) for f in where_to_look):
                if form in self.absent:
                    continue
                if form not in forms:
                    try:
                        forms[form] = self._read_form(r, form) or {}
                    except Exception:
                        forms[form] = {}
                    if not forms[form]:
                        self.absent.add(form)
                v = next((str(forms[form][k]) for k in keys if forms[form].get(k) not in (None, "")), None)
                if v is not None and name not in out:
                    out[name] = v
        if band in ("5g", "5g_2"):         # does it offer 160 MHz here
            try:
                cap = (self._read_form(r, "region") or {}).get("capability")
                out["widths"] = [str(x) for x in cap.get(f"htmode_{band}") or cap.get("htmode_5g") or []]
            except Exception:
                pass
        nat = forms.get("nat?form=setting") or {}
        if nat.get("boost_support") == "no":
            out.pop("boost", None)
        return out

    def _with(self, work):
        """Logs in, does the work and logs out. Raises Busy when someone else is logged in."""
        with self._lock:
            r = self._client()
            try:
                return work(r)
            finally:
                self._logout(r)

    def reach(self) -> None:
        """Tries the router right now, so nobody has to wait for the next round after logging out. Blocking."""
        if not self.ready:
            return
        self.more_ts, self.refused = 0.0, ""
        self.absent.clear()
        try:
            self._with(self._read_radio)
            self.last_error = None
        except Exception as e:
            self.last_error = str(e) or type(e).__name__
            raise
        finally:
            self.panel_rev += 1

    def _set_radio(self, band: str, on: bool) -> None:
        conn = self._conn(band)
        if not conn:
            raise ValueError("NetMaster cannot turn that band off and on")

        def work(r):
            if self._is_on(r, band)[0] != on:
                self._switch_radio(r, conn, band, on)
            self.radio[band] = on
        try:
            self._with(work)
        finally:
            self.panel_rev += 1

    def _switch_radio(self, r, conn, band: str, on: bool) -> None:
        """Tries one way after the other until the band is as it should be and everything else is as before."""
        form = f"wireless_{band}"

        def read() -> dict:
            try:
                return self._read_form(r, form) or {}
            except Exception:               # some models only answer in the library's own way
                return {}

        def rest(d: dict) -> dict:
            return {k: str(d[k]) for k in KEEP if k != "enable" and k in d}
        raw, known, named = read(), self._can(band, "enable"), self._prefixed(r, band)
        ways = [("library", False, False), *(WAYS if raw else ())]
        ways.sort(key=lambda w: (list(w) != known, w[0] != "library", w[1] != named))
        answered = False
        for way in ways:
            try:
                if way[0] == "library":
                    r.set_wifi(conn, enable=on)
                else:
                    self._write_radio(r, form, {"enable": "on" if on else "off"}, way, raw)
            except Exception as e:          # never the answer itself: the password may be in it
                self.ctx.log.info("turn %s %s %s: %s", "on" if on else "off", band, way, type(e).__name__)
            start = time.monotonic()
            while True:
                now = self._is_on(r, band)[0]
                answered = now is not None
                if now == on and (not raw or not (d := read()) or rest(d) == rest(raw)):
                    self._learn(band, ["enable"], list(way))
                    return
                # one that answers, and has not changed, is not waited for
                if time.monotonic() - start > (TUNE_WAIT_S / 4 if answered else TUNE_WAIT_S):
                    break
                time.sleep(2)
        if raw and (d := read()) and rest(d) != rest(raw):
            raise RuntimeError("The router did not accept the change, and it is not certain that everything is as before. Check its Wi-Fi settings.")
        if answered and not on and not known:
            self._learn(band, ["enable"], None)     # the button is not shown any more
        raise RuntimeError("The router did not change the Wi-Fi")

    def _write_radio(self, r, form: str, pairs: dict, way: tuple, raw: dict) -> None:
        """Sends a radio's form: the whole of it if the way says so, and with the names the way says."""
        op, prefixed, whole = way
        if whole:
            pairs = {k: v for k, v in raw.items() if PAGE.fullmatch(k) and isinstance(v, (str, int))} | pairs
        pre = f"{form}_" if prefixed else ""
        r.request(self._path(form), urlencode({"operation": op, **{pre + k: v for k, v in pairs.items()}}))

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

    # "where" tells other modules which of a module's routers it is. Here every router has a module of its own.
    def _mine(self, where: str) -> None:
        if where != self.ctx.device or not self.ready:
            raise ValueError("NetMaster cannot control that router")

    def wifi_control(self) -> list[dict]:
        """The routers this module can control: [{"where", "name", "host", "bands": [those that are on]}]."""
        return [{"where": self.ctx.device, "name": self.name, "host": self.host,
                 "bands": [] if self._own_wifi() else [b for b in BANDS if self.radio.get(b) and self._can(b, "enable") != []]}] if self.ready and not self.extender else []

    def router_load(self) -> dict | None:
        """How hard the router works, in per cent: {"host", "cpu", "mem"}. None when it does not tell."""
        if not self.load or time.time() - self.load[-1][0] > 1800:
            return None
        mem = self.load[-1][2]      # the lowest processor load of the latest readings: being read costs the router some by itself
        return {"host": self.host, "cpu": min(x[1] for x in self.load) * 100, "mem": mem * 100 if isinstance(mem, (int, float)) else None}

    def wifi_settings(self) -> list[dict]:
        """The bands that are on and can be tuned: [{"where", "band", "name", "host", "ssid", "channel" ("auto" or a number
        as text), "now" (the channel in use, if known), "width", "power", "changed", "widths": [those the router offers, if it tells], "more": {name: value},
        "locked": [settings this router has turned out not to take], "proven": [those it has taken]}]. "more" has
        the other settings in TUNE that this router has. Band "all": what is set for the whole router, only "more"."""
        name = self.name
        return [{"where": self.ctx.device, "band": b, "name": name, "host": self.host, "changed": b in self.was, "widths": d.get("widths") or [],
                 "locked": [n for n in TUNE if self._can(b, n) == []], "proven": [n for n in TUNE if self._can(b, n)],
                 "more": {x: v for x, v in d.items() if x in TUNE and x not in ("channel", "width", "power")}}
                | {x: d.get(x) for x in ("ssid", "channel", "now", "width", "power")}
                for b, d in self.radio_set.items() if self.ready and not self.extender and (b == "all" or self.radio.get(b))]

    def unread(self) -> list[dict]:
        """Bands the router did not tell about: [{"where", "band", "name", "why"}]."""
        name = self.name
        return [{"where": self.ctx.device, "band": b, "name": name, "why": why} for b, why in self.band_error.items()] if self.ready and not self.extender else []

    def tune(self, where: str, band: str, **change: str) -> None:
        """Changes settings (see TUNE), and checks that the router took them and kept everything else. Blocking."""
        for k, v in change.items():
            ok = TUNE[k][2] if k in TUNE else ()
            if v not in (ok.get(band, ()) if isinstance(ok, dict) else ok) or ("{b}" in TUNE[k][0][0]) != (band != "all"):
                raise ValueError("The router cannot be set like that")
        self._mine(where)
        self._tune(band, change, keep=True)

    def restore(self, where: str, band: str) -> None:
        """Puts back what the router had before the first change. Blocking."""
        self._mine(where)
        if band in self.was:
            self._tune(band, self.was[band], keep=False)
            del self.was[band]
            self._save_was()

    def _can(self, band: str, name: str) -> list | None:
        """The way in which this router is known to take a setting. [] when it does not take it, None when it has not been tried."""
        got = self.can.get(f"{band}/{name}") or {}
        if got.get("way"):
            return got["way"]
        return [] if got.get("v") == self.meta.get("version") and time.time() - got.get("at", 0) < FORGET_S else None

    def _learn(self, band: str, names, way: list | None) -> None:
        for name in names:
            self.can[f"{band}/{name}"] = {"way": way, "v": self.meta.get("version"), "at": time.time()}
        self._save("can_set.json", self.can)

    @staticmethod
    def _prefixed(r, band: str) -> bool:
        """Does this router say wireless_2g_channel (or only channel)?"""
        try:
            return any(k.startswith(f"wireless_{band}_") for k in r.request(f"admin/wireless?form=wireless_{band}", "operation=read"))
        except Exception:
            return True

    def _save_was(self) -> None:
        self._save("wifi_before.json", self.was)

    def _tune(self, band: str, change: dict, keep: bool) -> None:
        if band not in BANDS and band != "all":
            raise ValueError("NetMaster cannot control that router")
        if self._own_wifi():
            raise ValueError("NetMaster's own computer uses Wi-Fi, so it could lose contact in the middle. Connect it with a cable first.")
        conn, slow = self._conn(band), "boost" in change

        raw: dict[str, dict] = {}       # form -> everything in it before the change, for the models that want all of it back

        def look(r) -> tuple[dict, dict, dict]:
            """(the settings by our names, where each one is, everything that must stay as it is)"""
            now, place, rest = {}, {}, {}
            for name in change:
                for form in (f.replace("{b}", band) for f in TUNE[name][0]):
                    try:
                        d = self._read_form(r, form) or {}
                    except Exception:
                        if len(TUNE[name][0]) == 1:
                            raise
                        continue
                    k = next((k for k in TUNE[name][1] if d.get(k) not in (None, "")), None)
                    if not k:
                        continue
                    now[name], place[name] = str(d[k]), (form, k)
                    raw.setdefault(form, d)
                    mine = {k2 for n in change for k2 in TUNE[n][1]}
                    # of a radio's own form only what decides who may join it: the router itself adjusts the rest to the channel
                    rest[form] = {x: str(v) for x, v in d.items() if x not in mine and not VOLATILE.search(x)
                                  and (not form.startswith("wireless_") or form == EXTRA or x in KEEP)}
                    break
            return now, place, rest

        def write(r, values: dict, place: dict, way: tuple) -> None:
            op, prefixed, whole = way
            forms: dict[str, dict] = {}
            for k, v in values.items():
                forms.setdefault(place[k][0], {})[place[k][1]] = v
            for form, pairs in forms.items():
                if not radio(form):
                    if whole:               # as the router's own page does
                        pairs = {k: v for k, v in raw[form].items() if isinstance(v, (str, int))} | pairs
                    r.request(self._path(form), urlencode({"operation": "write", **pairs}))
                    continue
                if op == "library":
                    r.set_wifi(conn, **pairs)
                    continue
                self._write_radio(r, form, pairs, way, raw[form])

        def radio(form: str) -> bool:
            return form.startswith("wireless_") and form != EXTRA

        def took(r, want: dict, rest: dict, patient: bool = True) -> bool | None:
            """None: something else was changed too. Without patience a router that answers, and has not changed, is not waited for."""
            start, answers = time.monotonic(), 0
            while True:
                try:
                    now, _, after = look(r)
                    answers += 1
                    if after == rest and all(now.get(k) == v for k, v in want.items()):
                        return True
                    other = after != rest
                except Exception:           # it does not answer while the Wi-Fi restarts
                    answers, other = 0, False
                gone = time.monotonic() - start
                if gone > TUNE_WAIT_S or not patient and answers > 2 and gone > TUNE_WAIT_S / 4:
                    return None if other else False
                time.sleep(2)

        def put(r, values: dict, place: dict, rest: dict, ways: list[tuple], undo: bool = False) -> tuple | None:
            """Writes in one way after the other until everything is as it should be. Returns the way that worked.
            Stops at once if something else was changed, unless it is to undo just that."""
            for way in ways:
                try:
                    write(r, values, place, way)
                except Exception as e:      # never the answer itself: the password may be in it
                    self.ctx.log.info("tune %s %s: %s", band, way, type(e).__name__)
                done = took(r, values, rest, way == ways[-1])
                if done:
                    return way
                if done is None and not undo:
                    break
            return None

        def work(r):
            old, place, rest = look(r)
            if not old:
                raise ValueError("NetMaster cannot change this on that router")
            had = dict(self.was.get(band) or {})
            todo = {k: v for k, v in change.items() if k in old and old[k] != v}
            if not todo:
                return
            if keep:                        # written first, so a crash cannot lose it
                self.was[band] = {**{k: old[k] for k in todo}, **had}
                self._save_was()
            named = self._prefixed(r, band)
            # the way that worked before goes first, and then the kind of names that the router itself answers with
            ways = list(WAYS) if any(radio(place[k][0]) for k in todo) else [WAYS[1], WAYS[0]]
            if len(ways) > 2 and not r.set_wifi.__func__.__module__.endswith(".c6u") and not set(todo) - {"channel", "width", "power"}:
                ways.insert(0, ("library", False, False))      # the library has its own way for this model
            ways.sort(key=lambda w: (list(w) not in [self._can(band, k) for k in todo], w[0] != "library", w[1] != named))
            way = put(r, todo, place, rest, ways)
            if way:
                self._learn(band, todo, list(way))
                self._keep(band, todo)
                if band != "all":
                    try:
                        self._keep(band, self._details(r, band) or {})
                    except Exception:
                        pass
                if slow:
                    with self.ctx.expect(self.host):
                        try:
                            r.reboot()      # the router only uses it after a restart
                        except Exception:   # it may have begun by itself
                            pass
                return
            was = {k: old[k] for k in todo}
            if not took(r, was, rest, False) and not put(r, was, place, rest, sorted(ways, key=lambda w: not w[2]), undo=True):
                raise RuntimeError("The router did not accept the change, and it is not certain that everything is as before. Check its Wi-Fi settings.")
            if keep:
                self.was.pop(band)
                if had:
                    self.was[band] = had
                self._save_was()
            # a router that has never taken this from us does not understand it, whatever the value is
            if (len(todo) == 1 or not set(todo) - {"channel", "width"}) and not RADAR & {todo.get("channel")}:
                self._learn(band, [k for k in todo if not self._can(band, k)], None)
            raise RuntimeError("The router did not accept the change, so it is as before")
        try:
            before = self.radio_set.get(band, {}).get("boost")
            with self.ctx.expect(self.host, "wifi", () if band == "all" else (band,)):
                self._with(work)
            if slow and self.radio_set.get(band, {}).get("boost") != before:
                self.restarted = time.time()
                self._wait_back()
        finally:
            self.panel_rev += 1

    def _wait_back(self) -> None:
        """Waits until a restarting router lets us in again. Blocking."""
        end = time.monotonic() + REBOOT_S
        time.sleep(20)
        while True:
            try:
                self._with(lambda r: r.request("admin/nat?form=setting", "operation=read"))
                return
            except Exception:
                if time.monotonic() > end:
                    raise RuntimeError("The router has not come back after its restart yet") from None
            time.sleep(8)

    def hold_off(self, where: str, band: str, seconds: float) -> None:
        """Turns a band off; it is turned on again after that time, whatever happens. seconds 0: stays off. Blocking."""
        self._mine(where)
        if band not in BANDS:
            raise ValueError("NetMaster cannot control that router")
        if self._own_wifi():
            raise ValueError("NetMaster's own computer uses Wi-Fi, so it could not turn it on again. Connect it with a cable first.")
        if seconds:
            self.off_until[band] = time.time() + seconds
            self._save("wifi_off.json", self.off_until)     # before it goes off, so a crash cannot leave it off
        elif self.off_until.pop(band, None):
            self._save("wifi_off.json", self.off_until)
        with self.ctx.expect(self.host, "wifi", (band,), seconds or math.inf):
            self._set_radio(band, False)

    def turn_on(self, where: str, band: str) -> None:
        """Turns a band on. If it fails, it is tried again until it works. Blocking."""
        self._mine(where)
        self.off_until[band] = time.time()
        with self.ctx.expect(self.host, "wifi", (band,)):
            self._set_radio(band, True)
        self.off_until.pop(band, None)
        self.radio_error.pop(band, None)
        self._save("wifi_off.json", self.off_until)

    def restart(self, where: str) -> None:
        """Restarts the router. Blocking."""
        self._mine(where)
        with self._lock, self.ctx.expect(self.host):
            r = self._client()
            try:
                r.reboot()                  # no logout: it is already going down
            except OSError:                 # so the answer may be lost
                pass

    async def _keep_wifi(self) -> None:
        """Turns Wi-Fi on again when its time is up."""
        fails: dict[str, int] = {}
        while True:
            for band in [b for b, t in self.off_until.items() if t <= time.time()] if self.ready else []:
                try:
                    await self.ctx.to_thread(self.turn_on, self.ctx.device, band)
                    fails.pop(band, None)
                except Exception as e:
                    fails[band] = fails.get(band, 0) + 1
                    self.radio_error[band] = str(e) or type(e).__name__
                    self.panel_rev += 1
                    if fails[band] == 6:
                        self.ctx.emit("system", "warning", "Could not turn the Wi-Fi on again", f"{self.name} {BANDS[band]}: {self.radio_error[band]}", self.host or "")
            await self.ctx.sleep(10 if fails else 2)

    def _button(self, aid: str, value: str, label: str, sure: str) -> dict:
        armed = time.time() - self.armed.get(f"{aid}/{value}", 0) < CONFIRM_S
        return {"id": aid, "value": value, "label": sure if armed else label, **({"style": "danger"} if armed else {})}

    def confirmed(self, aid: str, value: str) -> bool:
        """Is this the second press? The first one only changes the button."""
        k = f"{aid}/{value}"
        self.panel_rev += 1
        if time.time() - self.armed.pop(k, 0) < CONFIRM_S:
            return True
        self.armed[k] = time.time()
        return False

    def panel(self) -> dict | None:
        if not self.ready:
            return None
        rows, name = [], self.name
        for band, label in BANDS.items():
            on, until = self.radio.get(band), self.off_until.get(band)
            if on is None:
                if why := self.band_error.get(band):
                    rows.append({"label": f"{name} {label}", "short": label, "value": f"the router did not tell · {why}", "state": "degraded",
                                 "actions": [{"id": "read_wifi", "label": "Try again"}]})
                continue
            value = "on" if on else "off"
            if on and (ch := (self.radio_set.get(band) or {}).get("now")):
                value += f" · channel {ch}"
            if not on and until:
                value += " · " + ("turning on now" if until <= time.time() else f"turns on by itself at {time.strftime('%H:%M:%S', time.localtime(until))}")
            if not on and band in self.radio_error:
                value += f" · {self.radio_error[band]}"
            rows.append({"label": f"{name} {label}", "short": label, "value": value, "state": "up" if on else "degraded",
                         "actions": [] if self.extender or on and self._can(band, "enable") == [] else [self._switch(band, on)]})
        kind = "main router" if self.main else "access point"
        if self.extender:
            kind = " · ".join(["range extender", *(f"{LINK[min(n, 3)]} on {BANDS[b]}" for b, n in self.link.items())])
        again = time.time() - self.restarted < 120 and self.ctx.expected(self.host)
        rows.append({"label": name, "value": "restarting, back in about two minutes" if again else self.last_error or kind, "state": "" if again or not self.last_error else "down" if self._fails else "degraded",
                     "actions": [*([{"id": "read_wifi", "label": "Try again"}] if self.last_error and not again else []), self._button("restart", "", "Restart", "Yes, restart it")]})
        mesh = self.mesh.panel()
        bands = {label: {"on": self.radio[b], "channel": (self.radio_set.get(b) or {}).get("now")} for b, label in BANDS.items() if self.radio.get(b) is not None}
        return {"panels": [{"id": "wifi-control", "place": "network/wifi", "place_label": "Wi-Fi", "list": "wifi-control", "router": self.host, "bands": bands, "title": "Wi-Fi on and off", "rows": rows,
                            "note": "Devices on a Wi-Fi that is turned off lose contact until it is on again. A restart takes about two minutes, and the main router takes the internet with it."}, *([mesh] if mesh else [])]}

    def device_actions(self, mac: str, ip: str | None) -> list[dict] | None:
        """The same buttons on the router itself in the device list."""
        if not self.ready:
            return None
        if not ip or ip != self.host:
            return self.mesh.unit_actions(mac) or None
        return [*(self._switch(b, on, name) for b, name in BANDS.items() if (on := self.radio.get(b)) is not None and not self.extender and not (on and self._can(b, "enable") == [])),
                self._button("restart", "", "Restart", "Yes, restart it")]

    @staticmethod
    def _switch(band: str, on: bool, name: str = "") -> dict:
        if on:
            return {"id": "wifi_off", "label": f"Turn off Wi-Fi ({name})" if name else "Turn off", "options": [{"value": f"{band}:{s}", "label": t} for s, t in PERIODS]}
        return {"id": "wifi_on", "value": band, "label": f"Turn on Wi-Fi now ({name})" if name else "Turn on now", "style": "primary"}

    async def action(self, action_id: str, value: str | None = None) -> str:
        v = value or ""
        if action_id == "read_wifi":
            await self.ctx.to_thread(self.reach)
            return " "
        if action_id == "wifi_off":
            band, _, secs = v.partition(":")
            if secs not in [p[0] for p in PERIODS]:
                raise ValueError("Choose how long")
            await self.ctx.to_thread(self.hold_off, self.ctx.device, band, int(secs))
            return " "                      # the row shows it
        if action_id == "wifi_on":
            if v not in BANDS:
                raise ValueError("NetMaster cannot control that router")
            await self.ctx.to_thread(self.turn_on, self.ctx.device, v)
            return " "
        if action_id == "restart":
            if not self.confirmed(action_id, ""):
                return " "
            await self.ctx.to_thread(self.restart, self.ctx.device)
            self.restarted = time.time()
            self.panel_rev += 1
            return " "
        if action_id.startswith("mesh_"):
            await self.mesh.action(action_id, v)
            return " "
        raise ValueError("This module has no such action")

    def status(self) -> dict:
        return {"host": self.host, "name": self.model if self.model and self.model != "unknown" else None,
                "model": self.model, "log_lines": len(self.seen)}
