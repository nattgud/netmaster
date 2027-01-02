"""UniFi: access points, Wi-Fi devices and networks from a UniFi controller.

Works with a UniFi OS console (Cloud Key, Dream Machine, Cloud Gateway, Express: the Network application lives under
/proxy/network) and with a self-hosted UniFi Network application (port 8443, no prefix). Logs in with an API key
(X-API-KEY) or a local account. With an API key it first tries the classic API, which has everything (UniFi OS 4+
accepts the key there), and else the newer Integration API, which has less (no signal, no channel use, only restart).

Light on the controller: two small reads per round (devices and connected clients), the networks and blocked devices
every few minutes. Changes only when a button is pressed.
"""
from __future__ import annotations

import time

from netmaster.sdk import HttpSession, ModuleBase

BAND = {"ng": "2.4 GHz", "na": "5 GHz", "6e": "6 GHz"}
CONN = {"ng": "host_2g", "na": "host_5g", "6e": "Wi-Fi 6 GHz"}
TYPE = {"uap": "access point", "usw": "switch", "ugw": "gateway", "udm": "console", "uxg": "gateway",
        "ubb": "bridge", "uck": "console"}
# the controller's device states: connected, being updated, or lost
STATE = {1: ("up", "online"), 0: ("down", "offline"), 2: ("", "waiting to be adopted"), 4: ("", "updating firmware"),
         5: ("", "provisioning"), 6: ("down", "heartbeat missed"), 7: ("", "adopting"), 9: ("down", "adoption failed"),
         10: ("degraded", "isolated"), 11: ("degraded", "isolated")}
GOOD_24 = {1, 6, 11}


def _mac(m) -> str:
    return str(m or "").lower().replace("-", ":")


def _num(v, default=None):
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def _ago(s) -> str:
    """Seconds as a short duration: 45 s, 12 min, 3 h 5 min, 4 d 2 h."""
    s = int(s or 0)
    if s < 60:
        return f"{s} s"
    if s < 3600:
        return f"{s // 60} min"
    if s < 86400:
        return f"{s // 3600} h {s % 3600 // 60} min"
    return f"{s // 86400} d {s % 86400 // 3600} h"


def _rate(kbps) -> str:
    v = _num(kbps)
    if v is None or v <= 0:
        return ""
    return f"{v / 1000:.0f} Mbit/s" if v >= 1000 else f"{v:.0f} kbit/s"


def _bytes(n) -> str:
    v = _num(n, 0)
    for unit in ("B", "kB", "MB", "GB", "TB"):
        if v < 1000 or unit == "TB":
            return f"{v:.0f} {unit}" if unit == "B" else f"{v:.1f} {unit}"
        v /= 1000
    return ""


def _n(n, word: str) -> str:
    """1 device, 2 devices."""
    return "" if n is None else f"{n} {word}" + ("" if n == 1 else "s")


def _width(w) -> str:
    """HT20, VHT80, HE160, EHT320 or 40 → "80 MHz"."""
    import re
    m = re.search(r"\d+", str(w or ""))
    return f"{m.group()} MHz" if m else ""


def signal_word(dbm) -> tuple[str, str]:
    v = _num(dbm)
    if v is None:
        return "", ""
    if v >= -60:
        return "good", ""
    if v >= -70:
        return "okay", ""
    if v >= -80:
        return "weak", "degraded"
    return "very weak", "down"


class Api:
    """The controller. Blocking: run it with ctx.to_thread."""

    def __init__(self, url: str, site: str, key: str, user: str, pw: str, verify: bool):
        self.url, self.site, self.key, self.user, self.pw, self.verify = url.rstrip("/"), site or "default", key, user, pw, verify
        self.s: HttpSession | None = None
        self.pre = ""          # "/proxy/network" on UniFi OS
        self.kind = ""         # "UniFi OS" or "Network application"
        self.mode = ""         # "classic" or "integration"
        self.site_id = ""      # the Integration API's id for the site
        self.csrf = ""

    def _session(self) -> HttpSession:
        return HttpSession(self.url, verify_tls=self.verify, timeout=15,
                           headers={"X-API-KEY": self.key, "Accept": "application/json"} if self.key else
                           {"Accept": "application/json"})

    @staticmethod
    def _hdr(r, name: str) -> str:
        return next((v for k, v in r.headers.items() if k.lower() == name), "")

    def connect(self) -> None:
        if not self.url:
            raise RuntimeError("Fill in the controller's address in the module settings")
        if not self.key and not (self.user and self.pw):
            raise RuntimeError("Fill in an API key, or a username and password, in the module settings")
        self.s = self._session()
        if self.key:
            return self._connect_key()
        r = self.s.post("/api/auth/login", json={"username": self.user, "password": self.pw, "remember": True})
        if r.status == 200:
            self.pre, self.kind, self.mode = "/proxy/network", "UniFi OS", "classic"
            self.csrf = self._hdr(r, "x-csrf-token")
            return
        body = r.json() if self._is_json(r) else None
        classic = r.status in (404, 405) or (isinstance(body, dict) and "meta" in body)  # the Network application's own answer
        if r.status == 429 or not classic:
            self._refused(r)
        r = self.s.post("/api/login", json={"username": self.user, "password": self.pw})
        if r.ok:
            self.pre, self.kind, self.mode = "", "Network application", "classic"
            self.csrf = next((c.value for c in self.s.cookies if c.name.lower() == "csrf_token"), "")
            return
        self._refused(r)

    def _connect_key(self) -> None:
        for kind, pre in (("UniFi OS", "/proxy/network"), ("Network application", "")):
            r = self.s.get(f"{pre}/api/s/{self.site}/stat/health")
            if r.ok and self._is_json(r):
                self.pre, self.kind, self.mode = pre, kind, "classic"
                return
            if r.status == 429:
                self._refused(r)
        for kind, pre in (("UniFi OS", "/proxy/network/integration"), ("Network application", "/integration")):
            r = self.s.get(f"{pre}/v1/sites?limit=50")
            if r.ok and self._is_json(r):
                sites = (r.json() or {}).get("data") or []
                pick = next((x for x in sites if self.site in (x.get("internalReference"), x.get("name"), x.get("id"))), None)
                pick = pick or (sites[0] if len(sites) == 1 else None)
                if not pick:
                    raise RuntimeError(f"The controller has no site called {self.site}: "
                                       f"it has {', '.join(str(x.get('internalReference') or x.get('name')) for x in sites)}")
                self.pre, self.kind, self.mode, self.site_id = pre, kind, "integration", pick["id"]
                return
            if r.status in (401, 403, 429):
                self._refused(r)
        raise RuntimeError("No UniFi Network was found at that address. Check the address: a UniFi OS console "
                           "without a port, your own Network application usually with :8443")

    @staticmethod
    def _is_json(r) -> bool:
        try:
            r.json()
            return True
        except ValueError:
            return False

    @staticmethod
    def _refused(r):
        if r.status == 429:
            raise RuntimeError("The controller asks NetMaster to wait: too many logins. NetMaster tries again later")
        if r.status in (400, 401, 403):
            raise RuntimeError("The controller refused the login: check the API key, or the username and password "
                               "(a local account without two-step verification)")
        raise RuntimeError(f"The controller answered HTTP {r.status}")

    def _call(self, method: str, path: str, body=None):
        if not self.s:
            self.connect()
        h = {"X-CSRF-Token": self.csrf} if self.csrf and method != "GET" else None
        r = self.s.request(method, path, json=body, headers=h)
        if r.status == 401 and not self.key:  # the login ran out
            self.connect()
            h = {"X-CSRF-Token": self.csrf} if self.csrf and method != "GET" else None
            r = self.s.request(method, path, json=body, headers=h)
        if r.status in (401, 403) and method != "GET":
            raise RuntimeError("The controller did not allow it: the account (or API key) may only read. "
                               "Give it the role Site admin to use the buttons")
        if r.status in (401, 403, 429):
            self.s = None if r.status == 401 else self.s
            self._refused(r)
        new = self._hdr(r, "x-updated-csrf-token") or self._hdr(r, "x-csrf-token")
        self.csrf = new or self.csrf
        r.check()
        return r.json()

    # --- the classic API ---
    def get(self, what: str) -> list[dict]:
        d = self._call("GET", f"{self.pre}/api/s/{self.site}/{what}") or {}
        return d.get("data") or [] if isinstance(d, dict) else d

    def cmd(self, mgr: str, body: dict):
        return self._call("POST", f"{self.pre}/api/s/{self.site}/cmd/{mgr}", body)

    # --- the Integration API ---
    def iget(self, what: str) -> list[dict]:
        out, offset = [], 0
        while True:
            d = self._call("GET", f"{self.pre}/v1/sites/{self.site_id}/{what}?limit=200&offset={offset}") or {}
            out += d.get("data") or []
            offset += len(d.get("data") or [])
            if not d.get("data") or offset >= (d.get("totalCount") or 0):
                return out

    def iaction(self, what: str, body: dict):
        return self._call("POST", f"{self.pre}/v1/sites/{self.site_id}/{what}/actions", body)


class Module(ModuleBase):
    def __init__(self, ctx, settings, meta):
        super().__init__(ctx, settings, meta)
        s = settings
        self.api = Api(str(s.get("url") or "").strip(), str(s.get("site") or "default").strip(),
                       str(s.get("api_key") or "").strip(), str(s.get("username") or "").strip(),
                       str(s.get("password") or ""), bool(s.get("verify_tls", False)))
        self.devices: dict[str, dict] = {}    # UniFi devices by MAC
        self.clients: dict[str, dict] = {}    # connected clients by MAC
        self.blocked: list[dict] = []         # [{"mac", "name"}] blocked in the controller
        self.wlans: list[dict] = []
        self.read_ts = 0.0
        self.slow_ts = 0.0                    # networks and blocked devices: every few minutes
        self.was_down: set[str] = set()       # access points that were offline last round (for the alerts)
        self.told_fw: set[str] = set()
        self.first = True
        self.now_read = False
        self.confirm: dict[str, float] = {}   # "action/value" → when the first press came (restart, block)

    # ---------- reading ----------
    def _read(self):
        a = self.api
        if not a.s:
            a.connect()
        if a.mode == "integration":
            return self._read_integration()
        devs = a.get("stat/device")
        sta = a.get("stat/sta")
        slow = time.time() - self.slow_ts > 300
        wlans = blocked = None
        if slow:
            try:
                wlans = a.get("rest/wlanconf")
            except Exception:
                wlans = []
            try:
                blocked = [u for u in a.get("rest/user") if u.get("blocked")]
            except Exception:
                blocked = []
        return devs, sta, wlans, blocked

    def _read_integration(self):
        devs = [{"mac": d.get("macAddress"), "name": d.get("name"), "model": d.get("model"), "ip": d.get("ipAddress"),
                 "state": 1 if str(d.get("state")).upper() == "ONLINE" else 0, "version": d.get("firmwareVersion"),
                 "upgradable": bool(d.get("firmwareUpdatable")), "_id": d.get("id"),
                 "type": "uap" if "accessPoint" in (d.get("features") or []) or "accessPoint" in str(d.get("features"))
                 else "usw" if "switching" in str(d.get("features")) else ""}
                for d in self.api.iget("devices")]
        by_id = {d["_id"]: d["mac"] for d in devs}
        sta = [{"mac": c.get("macAddress"), "ip": c.get("ipAddress"), "name": c.get("name"),
                "is_wired": str(c.get("type")).upper() == "WIRED", "ap_mac": by_id.get(c.get("uplinkDeviceId")),
                "uptime": time.time() - _parse_ts(c.get("connectedAt")) if c.get("connectedAt") else None}
               for c in self.api.iget("clients")]
        return devs, sta, None, None

    def _apply(self, devs, sta, wlans, blocked) -> None:
        names = self.ctx.devices()
        new_devs = {}
        for d in devs:
            mac = _mac(d.get("mac"))
            if not mac:
                continue
            st = STATE.get(int(d.get("state") or 0), ("", f"state {d.get('state')}"))
            stats = {r.get("radio"): r for r in d.get("radio_table_stats") or []}
            conf = {r.get("radio"): r for r in d.get("radio_table") or []}
            radios = []
            for rad in sorted(set(stats) | set(conf), key=lambda x: list(BAND).index(x) if x in BAND else 9):
                rs, rc = stats.get(rad) or {}, conf.get(rad) or {}
                if not rad:
                    continue
                radios.append({"band": BAND.get(rad, rad), "radio": rad, "channel": rs.get("channel") or rc.get("channel"),
                               "width": rc.get("ht"), "power": rs.get("tx_power"), "use": _num(rs.get("cu_total")),
                               "clients": rs.get("num_sta"), "exp": _num(rs.get("satisfaction"))})
            up = d.get("uplink") or {}
            sysst = d.get("system-stats") or {}
            temps = [t.get("value") for t in d.get("temperatures") or [] if t.get("value") is not None]
            new_devs[mac] = {
                "mac": mac, "name": d.get("name") or d.get("model") or mac, "model": d.get("model") or "",
                "type": TYPE.get(d.get("type"), d.get("type") or "device"), "ap": d.get("type") == "uap" or bool(radios),
                "ip": d.get("ip") or "", "state": st[0], "state_text": st[1], "version": d.get("version") or "",
                "upgrade": d.get("upgrade_to_firmware") or ("newer version" if d.get("upgradable") else ""),
                "uptime": d.get("uptime"), "clients": d.get("num_sta"), "exp": _num(d.get("satisfaction")),
                "radios": radios, "locating": bool(d.get("locating")), "_id": d.get("_id"),
                "uplink": up, "cpu": _num(sysst.get("cpu")), "mem": _num(sysst.get("mem")),
                "temp": temps[0] if temps else d.get("general_temperature"), "seen": d.get("last_seen")}
        for m, d in new_devs.items():  # who it hangs on: a cable to a switch, or a wireless (mesh) link
            up = d["uplink"]
            parent = new_devs.get(_mac(up.get("uplink_mac") or up.get("uplink_remote_mac") or ""))
            pname = parent["name"] if parent else up.get("uplink_device_name") or ""
            if up.get("type") == "wireless":
                sig = f" · signal {up.get('signal') or up.get('rssi')} dBm" if up.get("signal") or up.get("rssi") else ""
                d["uplink_text"] = f"mesh via {pname}{sig}" if pname else f"mesh{sig}"
            elif up.get("type") == "wire":
                sp = f"{up['speed']} Mbit/s" if up.get("speed") else ""
                d["uplink_text"] = " · ".join(x for x in ["cable", sp, f"→ {pname}" if pname else "",
                                                          f"port {up['uplink_remote_port']}" if up.get("uplink_remote_port") else ""] if x)
            else:
                d["uplink_text"] = ""
        new_cl = {}
        for c in sta:
            mac = _mac(c.get("mac"))
            if not mac:
                continue
            nd = names.get(mac) or {}
            ap = new_devs.get(_mac(c.get("ap_mac") or c.get("sw_mac") or ""))
            new_cl[mac] = {
                "mac": mac, "ip": c.get("ip") or nd.get("ip") or "",
                "name": nd.get("name") or c.get("name") or c.get("hostname") or nd.get("hostname") or nd.get("vendor") or mac,
                "hostname": c.get("hostname") or "", "wired": bool(c.get("is_wired")), "guest": bool(c.get("is_guest")),
                "ap": ap["name"] if ap else "", "ap_mac": ap["mac"] if ap else "", "ssid": c.get("essid") or "",
                "radio": c.get("radio") or "", "band": BAND.get(c.get("radio"), ""), "channel": c.get("channel"),
                "signal": c.get("signal") if c.get("signal") is not None else c.get("rssi") if (c.get("rssi") or 0) < 0 else None,
                "exp": _num(c.get("satisfaction")), "tx": c.get("tx_rate"), "rx": c.get("rx_rate"),
                "uptime": c.get("uptime"), "down": _num(c.get("tx_bytes-r")), "up": _num(c.get("rx_bytes-r")),
                "usage": (_num(c.get("tx_bytes"), 0) or 0) + (_num(c.get("rx_bytes"), 0) or 0) or None,
                "proto": c.get("radio_proto") or "", "vendor": c.get("oui") or nd.get("vendor") or ""}
        self._alerts(new_devs)
        self.devices, self.clients = new_devs, new_cl
        if wlans is not None:
            self.wlans = [{"name": w.get("name") or "", "on": w.get("enabled", True), "guest": bool(w.get("is_guest")),
                           "hidden": bool(w.get("hide_ssid")), "security": w.get("security") or "",
                           "wpa": w.get("wpa_mode") or "", "wpa3": bool(w.get("wpa3_support") or w.get("wpa3_transition")),
                           "bands": w.get("wlan_bands") or ([w["wlan_band"]] if w.get("wlan_band") else []),
                           "id": w.get("_id")} for w in wlans]
        if blocked is not None:
            self.blocked = [{"mac": _mac(u.get("mac")), "name": (names.get(_mac(u.get("mac"))) or {}).get("name") or
                             u.get("name") or u.get("hostname") or _mac(u.get("mac"))} for u in blocked]
            self.slow_ts = time.time()
        self.ctx.report_clients([{"ip": c["ip"], "mac": c["mac"], "hostname": c["hostname"] or None,
                                  "down": c["down"], "up": c["up"], "usage": c["usage"], "signal": c["signal"],
                                  "online_s": c["uptime"], "ssid": c["ssid"] or None,
                                  "ap": (c["ap"] or None) if not c["wired"] else None,
                                  "ap_conn": {"ng": "host_2g", "na": "host_5g", "6e": "host_6g"}.get(c["radio"]) if not c["wired"] else None,
                                  "conn": (f"{CONN.get(c['radio'], c['band'])}" if not c["wired"] else "wired") +
                                          (f" · {c['ap']}" if c["ap"] and not c["wired"] else "")}
                                 for c in new_cl.values() if c["ip"]])
        self.read_ts = time.time()
        self.panel_rev += 1

    def _alerts(self, devs: dict) -> None:
        down = {m for m, d in devs.items() if d["state"] == "down"}
        if not self.first:
            for m in down - self.was_down:
                d = devs[m]
                self.ctx.emit("disruption", "warning", f"UniFi {d['name']} stopped responding",
                              f"The controller lost contact with {d['type']} {d['name']} ({d['ip'] or m}): {d['state_text']}.",
                              key=f"unifi-{m}", kind="unifi_offline")
            for m in self.was_down - down:
                if m in devs:
                    d = devs[m]
                    self.ctx.emit("disruption", "info", f"UniFi {d['name']} responds again", "", key=f"unifi-{m}",
                                  kind="unifi_offline")
        for m, d in devs.items():
            if d["upgrade"] and m not in self.told_fw:
                self.told_fw.add(m)
                self.ctx.emit("system", "info", f"UniFi {d['name']} has a firmware update",
                              f"Now {d['version']}, available: {d['upgrade']}. Update it in the UniFi controller.",
                              key=f"unifi-fw-{m}", kind="unifi_firmware")
        self.was_down, self.first = down, False

    async def run(self) -> None:
        while True:
            wait = max(10, int(_num(self.settings.get("interval_s"), 30) or 30))
            try:
                self._apply(*await self.ctx.to_thread(self._read))
                self.ok()
            except Exception as e:
                self.error(self._why(e))
                self.panel_rev += 1
                if "wait" in str(e) or "refused the login" in str(e):
                    wait = max(wait, 600)  # never hammer a login: UniFi locks the account after many failed tries
            for _ in range(wait):
                if self.now_read:
                    break
                await self.ctx.sleep(1)
            self.now_read = False

    def _why(self, e: Exception) -> str:
        """The error in words the user can act on."""
        import ssl
        why = getattr(e, "reason", e)
        if isinstance(why, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in str(e):
            return "The controller's certificate could not be checked: turn off Check the HTTPS certificate in the settings"
        if isinstance(e, (OSError, TimeoutError)):
            return f"The controller does not answer at {self.api.url}: check the address and that it is on"
        if isinstance(e, (RuntimeError, ValueError)):
            return str(e)
        return f"{type(e).__name__}: {e}"

    # ---------- what is wrong ----------
    def findings(self) -> list[tuple[str, str, str]]:
        """(state, title, what to do), most important first."""
        out = []
        aps = [d for d in self.devices.values() if d["ap"]]
        for d in self.devices.values():
            if d["state"] == "down":
                out.append(("down", f"{d['name']} does not respond",
                            f"{d['state_text']} · check its power (PoE) and cable; the controller has had no contact"))
            elif d["state"] == "degraded":
                out.append(("degraded", f"{d['name']} is cut off from the network", "it has lost its way to the network"))
        for d in aps:
            for r in d["radios"]:
                if r["use"] is not None and r["use"] >= 70:
                    out.append(("degraded", f"{d['name']}: the {r['band']} channel is busy ({r['use']:.0f} %)",
                                "the channel is shared with many devices or neighbours: try another channel" +
                                (" (1, 6 or 11)" if r["radio"] == "ng" else "")))
                if r["radio"] == "ng" and r["channel"] and int(r["channel"]) not in GOOD_24:
                    out.append(("degraded", f"{d['name']}: 2.4 GHz on channel {r['channel']}",
                                "only 1, 6 and 11 do not overlap each other: move it to one of them"))
        seen = {}
        for d in aps:  # two access points of yours on the same 5 GHz channel slow each other down
            for r in d["radios"]:
                if r["radio"] in ("na", "6e") and r["channel"] and d["state"] == "up":
                    seen.setdefault((r["radio"], r["channel"]), []).append(d["name"])
        for (rad, ch), who in seen.items():
            if len(who) > 1:
                out.append(("degraded", f"{' and '.join(who)} share {BAND[rad]} channel {ch}",
                            "access points close to each other should use different channels"))
        weak = [c for c in self.clients.values() if not c["wired"] and signal_word(c["signal"])[1] == "down"]
        if weak:
            out.append(("degraded", f"{len(weak)} devices have a very weak signal" if len(weak) > 1 else
                        f"{weak[0]['name']} has a very weak signal",
                        "move them closer to an access point, or add one where they are" if len(weak) > 1 else
                        "move it closer to an access point, or add one where it is"))
        poor = [c for c in self.clients.values() if not c["wired"] and c["exp"] is not None and 0 <= c["exp"] < 50
                and c not in weak]
        if poor:
            out.append(("degraded", f"{len(poor)} devices have a poor experience" if len(poor) > 1 else
                        f"{poor[0]['name']} has a poor experience",
                        "a weak signal, a busy channel or an old device: see Wi-Fi devices"))
        up = [d for d in self.devices.values() if d["upgrade"]]
        if up:
            out.append(("", f"Firmware update for {', '.join(d['name'] for d in up)}", "update in the UniFi controller"))
        return out

    # ---------- the panels ----------
    def panel(self):
        if not self.read_ts:
            msg = self.last_error or "Connecting to the UniFi controller…"
            row = [{"label": "UniFi", "value": msg, "state": "down" if self.last_error else ""}]
            return {"panels": [{"id": "unifi", "place": "devices/unifi", "place_label": "UniFi", "title": "UniFi", "rows": row}]}
        aps = sorted((d for d in self.devices.values() if d["ap"]), key=lambda d: d["name"].casefold())
        other = sorted((d for d in self.devices.values() if not d["ap"]), key=lambda d: d["name"].casefold())
        wifi = sorted((c for c in self.clients.values() if not c["wired"]),
                      key=lambda c: ({"down": 0, "degraded": 1}.get(self._cstate(c), 2), c["name"].casefold()))
        f = self.findings()
        n_bad = sum(1 for x in f if x[0] in ("down", "degraded"))
        summary = " · ".join(x for x in [
            _n(len(aps), "access point"), _n(len(wifi), "Wi-Fi device"),
            (f"{n_bad} things to look at" if n_bad > 1 else "1 thing to look at") if n_bad else "",
            self.last_error and "the last read failed"] if x)
        frows = [{"label": t, "value": what, "state": st, "key": f"f-{i}"} for i, (st, t, what) in enumerate(f)] or \
            [{"label": "Everything works", "value": "no access point or Wi-Fi problem found", "state": "up"}]
        classic = self.api.mode == "classic"
        acts = [{"id": "refresh", "label": "Read now"}]
        sections = [
            {"id": "aps", "title": "Access points", "open": True, "view": "aps", "badge": self._ap_badge(aps),
             "rows": [self._ap_row(d, classic) for d in aps]},
            {"id": "clients", "title": "Wi-Fi devices", "open": True, "view": "clients", "filter": True,
             "badge": self._client_badge(wifi), "rows": [self._client_row(c, classic) for c in wifi],
             "columns": CLIENT_COLUMNS},
        ]
        if other:
            down = sum(d["state"] == "down" for d in other)
            sections.append({"id": "other", "title": "Other UniFi devices", "open": False, "view": "aps",
                             "badge": f"{len(other) - down} of {len(other)} online" if down else f"{len(other)} online",
                             "rows": [self._ap_row(d, classic) for d in other]})
        if self.wlans:
            sections.append({"id": "wlans", "title": "Wi-Fi networks", "open": False, "rows": self._wlan_rows()})
        if self.blocked:
            sections.append({"id": "blocked", "title": "Blocked devices", "open": False,
                             "badge": str(len(self.blocked)),
                             "rows": [{"label": b["name"], "value": b["mac"], "state": "down", "key": f"b-{b['mac']}",
                                       "actions": [{"id": "unblock", "label": "Unblock", "value": b["mac"]}]}
                                      for b in self.blocked]})
        note = None
        if self.api.mode == "integration":
            note = ("Read with the Integration API: signal, channel use and most buttons are missing. "
                    "A local account (username and password) gives everything.")
        devices = {"id": "unifi", "place": "devices/unifi", "place_label": "UniFi", "title": "UniFi", "subtitle": summary, "actions": acts,
                   "note": note, "rows": frows if f else [], "sections": sections}
        over = {"id": "unifi-overview", "tab": "overview", "title": "UniFi Wi-Fi", "subtitle": summary,
                "link": {"tab": "devices", "label": "Show access points", "panel": "unifi"}, "rows": frows[:6]}
        if self.last_error:
            err = {"label": "Last read", "value": self.last_error, "state": "down"}
            devices["rows"] = [err] + devices["rows"]
            over["rows"] = [err] + over["rows"]
        return {"panels": [over, devices]}

    def _ap_badge(self, aps) -> str:
        down = sum(d["state"] == "down" for d in aps)
        return " · ".join(x for x in [f"{len(aps) - down} of {len(aps)} online" if down else f"{len(aps)} online",
                                       _n(sum(d['clients'] or 0 for d in aps), "device")] if x)

    def _client_badge(self, wifi) -> str:
        bands = {}
        for c in wifi:
            bands[c["band"] or "?"] = bands.get(c["band"] or "?", 0) + 1
        return " · ".join(f"{b}: {n}" for b, n in sorted(bands.items()) if b != "?")

    def _ap_row(self, d, classic) -> dict:
        radios = " · ".join(f"{r['band']} ch {r['channel']}" + (f" ({r['use']:.0f} % busy)" if r["use"] is not None else "")
                            for r in d["radios"] if r["channel"])
        acts = self._ap_acts(d, classic)
        exp = d["exp"] if d["exp"] is not None and d["exp"] >= 0 else None
        return {"label": d["name"], "key": d["mac"], "state": d["state"],
                "value": " · ".join(x for x in [d["state_text"], d["type"], d["model"], d["ip"],
                                                _n(d["clients"], "device"), radios] if x),
                "cells": {"status": {"text": d["state_text"], "dot": d["state"]},
                          "type": d["type"], "model": d["model"], "ip": d["ip"],
                          "clients": d["clients"], "exp": {"text": f"{exp:.0f} %", "state": "degraded" if exp < 70 else ""}
                          if exp is not None else "",
                          "uplink": d["uplink_text"],
                          "firmware": {"text": d["version"], "tip": f"update available: {d['upgrade']}", "state": "degraded"}
                          if d["upgrade"] else d["version"],
                          "uptime": _ago(d["uptime"]) if d["uptime"] else "",
                          "load": " · ".join(x for x in [f"CPU {d['cpu']:.0f} %" if d["cpu"] is not None else "",
                                                         f"memory {d['mem']:.0f} %" if d["mem"] is not None else "",
                                                         f"{d['temp']} °C" if d["temp"] else ""] if x)},
                "radios": [{"band": r["band"], "channel": r["channel"], "width": _width(r["width"]),
                            "use": r["use"], "clients": r["clients"], "power": f"{r['power']} dBm" if r["power"] else "",
                            "exp": r["exp"] if r["exp"] is not None and r["exp"] >= 0 else None, "radio": r["radio"]}
                           for r in d["radios"]],
                "actions": acts}

    def _cstate(self, c) -> str:
        s = signal_word(c["signal"])[1]
        if c["exp"] is not None and 0 <= c["exp"] < 50:
            return "down" if s == "down" else "degraded"
        return s or "up"

    def _client_row(self, c, classic) -> dict:
        word, sst = signal_word(c["signal"])
        st = self._cstate(c)
        exp = c["exp"] if c["exp"] is not None and c["exp"] >= 0 else None
        acts = self._client_acts(c, classic)
        return {"label": c["name"], "key": c["mac"], "state": st,
                "value": " · ".join(x for x in [c["ap"], c["ssid"], c["band"],
                                                f"signal {c['signal']} dBm" if c["signal"] is not None else "",
                                                f"experience {exp:.0f} %" if exp is not None else ""] if x),
                "cells": {"ap": c["ap"], "ssid": c["ssid"], "band": c["band"],
                          "channel": c["channel"],
                          "signal": {"text": word, "state": sst, "tip": f"{c['signal']} dBm"} if word else "",
                          "exp": {"text": f"{exp:.0f} %", "state": "down" if exp < 50 else "degraded" if exp < 70 else ""}
                          if exp is not None else "",
                          "speed": " / ".join(x for x in [_rate(c["tx"]), _rate(c["rx"])] if x),
                          "proto": {"ax": "Wi-Fi 6", "be": "Wi-Fi 7", "ac": "Wi-Fi 5", "n": "Wi-Fi 4", "g": "Wi-Fi 3"}.get(
                              str(c["proto"]).replace("6e", "ax"), c["proto"]),
                          "ip": c["ip"], "mac": c["mac"], "vendor": c["vendor"],
                          "connected": _ago(c["uptime"]) if c["uptime"] else "",
                          "traffic": _bytes(c["usage"]) if c["usage"] else ""},
                "sort": {"signal": c["signal"], "exp": exp, "connected": c["uptime"], "traffic": c["usage"], "speed": c["tx"]},
                "actions": acts}

    def _wlan_rows(self) -> list[dict]:
        per = {}
        for c in self.clients.values():
            if c["ssid"]:
                per[c["ssid"]] = per.get(c["ssid"], 0) + 1
        rows = []
        for w in sorted(self.wlans, key=lambda w: w["name"].casefold()):
            sec = "open, no password" if w["security"] == "open" else \
                ("WPA3" if w["wpa3"] and w["wpa"] != "wpa2" else "WPA2" if w["wpa"] in ("wpa2", "") else w["wpa"].upper())
            st = "" if not w["on"] else "down" if w["security"] == "open" and not w["guest"] else "up"
            rows.append({"label": w["name"], "state": st, "key": f"w-{w['id']}",
                         "value": " · ".join(x for x in ["off" if not w["on"] else _n(per.get(w['name'], 0), "device"),
                                                         sec, "guest network" if w["guest"] else "",
                                                         "hidden" if w["hidden"] else "",
                                                         ", ".join(BAND.get({"2g": "ng", "5g": "na", "6g": "6e"}.get(b, b), b)
                                                                   for b in w["bands"])] if x)})
        return rows

    def _confirm_act(self, aid, value, label, confirm_label, icon=None) -> dict:
        armed = time.time() - self.confirm.get(f"{aid}/{value}", 0) < 20
        return {"id": aid, "value": value, "label": confirm_label if armed else label, "icon": icon or aid,
                **({"style": "danger"} if armed else {})}

    # ---------- the device list ----------
    def _ap_acts(self, d, classic) -> list[dict]:
        acts = []
        if classic:
            acts.append({"id": "locate", "label": "Stop blinking" if d["locating"] else "Blink its light", "value": d["mac"],
                         "icon": "locate", **({"style": "primary"} if d["locating"] else {})})
        if classic or d.get("_id"):
            acts.append(self._confirm_act("restart", d["mac"], "Restart", "Confirm restart"))
        return acts

    def _client_acts(self, c, classic) -> list[dict]:
        acts = []
        if classic:
            acts.append({"id": "kick", "label": "Reconnect", "value": c["mac"], "icon": "reconnect"})
            acts.append(self._confirm_act("block", c["mac"], "Block", "Confirm block", icon="block"))
        return acts

    def device_actions(self, mac, ip):
        """The same buttons on the device itself in NetMaster's device list."""
        classic, key = self.api.mode == "classic", _mac(mac)
        if classic and any(b["mac"] == key for b in self.blocked):
            return [{"id": "unblock", "label": "Unblock", "value": key}]
        if c := self.clients.get(key):
            return None if c["wired"] else self._client_acts(c, classic)
        d = self.devices.get(key)
        return self._ap_acts(d, classic) if d else None

    def device_info(self, mac, ip):
        c = self.clients.get(_mac(mac))
        if not c:
            d = self.devices.get(_mac(mac))
            return [{"label": "UniFi", "value": " · ".join(x for x in [d["type"], d["model"], d["state_text"], d["version"]] if x)}] if d else None
        if c["wired"]:
            return [{"label": "UniFi", "value": "cable" + (f" · {c['ap']}" if c["ap"] else "")}]
        word = signal_word(c["signal"])[0]
        return [{"label": "Wi-Fi (UniFi)", "value": " · ".join(x for x in [
            c["ap"], c["ssid"], c["band"], f"channel {c['channel']}" if c["channel"] else "",
            f"signal {word} ({c['signal']} dBm)" if word else "",
            f"experience {c['exp']:.0f} %" if c["exp"] is not None and c["exp"] >= 0 else "",
            f"connected {_ago(c['uptime'])}" if c["uptime"] else ""] if x)}]

    def status(self) -> dict:
        if not self.read_ts:
            return {}
        aps = [d for d in self.devices.values() if d["ap"]]
        return {"rows": [{"label": "Controller", "value": " · ".join(x for x in [self.api.kind, self.api.url,
                          "Integration API" if self.api.mode == "integration" else ""] if x), "state": "up"},
                         {"label": "Access points", "value": f"{sum(d['state'] == 'up' for d in aps)} of {len(aps)} online",
                          "state": "up" if all(d["state"] == "up" for d in aps) else "degraded"},
                         {"label": "Wi-Fi devices", "value": str(sum(not c["wired"] for c in self.clients.values())), "state": "up"}]}

    # ---------- the buttons ----------
    async def action(self, action_id: str, value: str | None = None) -> str:
        a, v = self.api, _mac(value)
        if action_id == "refresh":
            self.now_read = True
            return "Reading now"
        if action_id in ("restart", "block"):  # two presses: the first asks
            k = f"{action_id}/{v}"
            if time.time() - self.confirm.get(k, 0) > 20:
                self.confirm[k] = time.time()
                self.panel_rev += 1
                return "Press again to confirm"
            self.confirm.pop(k, None)
        if action_id == "locate" and a.mode != "classic":
            raise ValueError("Not possible with the Integration API: log in with a username and password instead")
        if action_id in ("locate", "restart"):
            d = self.devices.get(v)
            if not d:
                raise ValueError("The controller does not know that device")
            if action_id == "restart":
                # what hangs on a switch or gateway is not known here, so all of it may lose contact
                with self.ctx.expect(d["ip"] or v, wide=not d["ap"]):
                    if a.mode == "integration":
                        await self.ctx.to_thread(a.iaction, f"devices/{d['_id']}", {"action": "RESTART"})
                    else:
                        await self.ctx.to_thread(a.cmd, "devmgr", {"cmd": "restart", "mac": v, "reboot_type": "soft"})
                self.now_read = True
                return f"{d['name']} restarts. It is back in about two minutes; its devices move to other access points meanwhile."
            on = not d["locating"]
            await self.ctx.to_thread(a.cmd, "devmgr", {"cmd": "set-locate" if on else "unset-locate", "mac": v})
            d["locating"] = on
            self.panel_rev += 1
            self.now_read = True
            return f"{d['name']} blinks its light" if on else f"{d['name']} stopped blinking"
        if not a.mode:
            raise ValueError("NetMaster is not connected to the controller yet")
        if action_id in ("kick", "block", "unblock"):
            if a.mode != "classic":
                raise ValueError("Not possible with the Integration API: log in with a username and password instead")
            name = (self.clients.get(v) or {}).get("name") or next((b["name"] for b in self.blocked if b["mac"] == v), v)
            cmd = {"kick": "kick-sta", "block": "block-sta", "unblock": "unblock-sta"}[action_id]
            await self.ctx.to_thread(a.cmd, "stamgr", {"cmd": cmd, "mac": v})
            self.slow_ts = 0  # read the blocked list again
            self.now_read = True
            return {"kick": f"{name} was disconnected and connects again in a few seconds",
                    "block": f"{name} is blocked from Wi-Fi in UniFi",
                    "unblock": f"{name} may use Wi-Fi again"}[action_id]
        raise ValueError("This module has no such action")


def _parse_ts(v) -> float:
    from datetime import datetime
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return time.time()


# The Wi-Fi devices table: the first ones show unless the user picks others under Columns.
CLIENT_COLUMNS = [
    {"id": "signal", "label": "Signal", "first": -1}, {"id": "exp", "label": "Experience"}, {"id": "ap", "label": "Access point"},
    {"id": "band", "label": "Band"}, {"id": "ssid", "label": "Network"}, {"id": "connected", "label": "Connected for"},
    {"id": "channel", "label": "Channel", "default": False}, {"id": "speed", "label": "Link speed", "default": False},
    {"id": "proto", "label": "Wi-Fi standard", "default": False}, {"id": "ip", "label": "IP address", "default": False},
    {"id": "mac", "label": "MAC", "default": False}, {"id": "vendor", "label": "Maker", "default": False},
    {"id": "traffic", "label": "Traffic", "default": False},
]
