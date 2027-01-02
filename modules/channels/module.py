"""Wi-Fi and Zigbee channels: which networks share the air with yours, and where Wi-Fi and Zigbee overlap.

Wi-Fi: scans the networks around the computer NetMaster runs on.
    Linux / Home Assistant: `iw dev <wlan> scan` (needs NET_ADMIN; the Home Assistant app has it). Gives the
    channel width too. Windows: `netsh wlan show networks mode=bssid` (the width is not known, 20 MHz assumed).
    Your own networks are the Wi-Fi names your devices are connected to (from the router module), plus any
    names in the settings.
Zigbee (ZHA): found automatically in Home Assistant. Its diagnostics give the channel and an energy scan of
    all 16 Zigbee channels (the radio is busy for about 4 seconds), so it runs once a day or on "Scan now".
Bluetooth: picks its own channels, but its three advertising channels sit at fixed places, shown as markers.

ZHA tools: open the network for a new device and follow it step by step, check that it really works
afterwards, see every Zigbee device's signal, battery and last contact, and a short log of ZHA's warnings
in plain words. All of this talks to ZHA through zhalink.py.

Channels are never changed: the panel shows the overlaps and suggests better channels.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

from netmaster.sdk import ModuleBase

HA = os.environ.get("NETMASTER_PLATFORM") == "homeassistant"
SUPERVISOR = os.environ.get("NETMASTER_SUPERVISOR_URL", "http://supervisor")
META = "channels_state"

ZB_CHANNELS = range(11, 27)
BLE_ADV = {37: 2402, 38: 2426, 39: 2480}  # Bluetooth LE advertising channels (MHz)
WIFI24_BEST = (1, 6, 11)
WIFI5_BLOCKS = [(36, 48), (52, 64), (100, 112), (116, 128), (132, 144), (149, 161)]  # 80 MHz blocks
DFS = range(52, 145)


def zb_freq(ch: int) -> int:
    return 2405 + 5 * (ch - 11)


def wifi_freq(ch: int) -> int:
    if ch == 14:
        return 2484
    return 2407 + 5 * ch if ch <= 14 else 5000 + 5 * ch


def wifi_chan(freq: int) -> int:
    if freq == 2484:
        return 14
    return (freq - 2407) // 5 if freq < 3000 else (freq - 5000) // 5


def strength(dbm: float | None) -> int:
    """How much a network disturbs: 3 strong, 2 clear, 1 weak, 0 too weak to matter."""
    if dbm is None:
        return 1
    return 3 if dbm >= -67 else 2 if dbm >= -78 else 1 if dbm >= -88 else 0


def overlap(a: tuple[float, float], b: tuple[float, float]) -> float:
    return max(0.0, min(a[1], b[1]) - max(a[0], b[0]))


# ---------- Wi-Fi scanning ----------
def _iw_iface() -> str | None:
    out = subprocess.run(["iw", "dev"], capture_output=True, text=True, timeout=10).stdout
    m = re.search(r"Interface\s+(\S+)", out)
    return m.group(1) if m else None


def iw_name(text: str) -> str:
    """The name as people write it: iw gives å as \\xc3\\xa5, and a hidden network as a row of \\x00."""
    raw = re.sub(rb"\\x([0-9a-f]{2})", lambda m: bytes([int(m.group(1), 16)]), text.encode())
    return raw.decode("utf-8", "replace").replace("\0", "").strip()


def iw_security(part: str, line: str) -> set[str]:
    if part == "WPA":
        return {"WPA"}
    if "802.1X" in line or "EAP" in line:
        return {"WPA2 Enterprise"}
    return {name for key, name in (("PSK", "WPA2"), ("SAE", "WPA3"), ("OWE", "Enhanced Open")) if key in line}


def parse_iw(text: str) -> list[dict]:
    nets, cur, part = [], None, ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line.startswith("*"):
            part = line.split(":", 1)[0]        # the part of the answer that the lines with * belong to
        m = re.match(r"BSS ([0-9a-f:]{17})", line)
        if m:
            cur = {"bssid": m.group(1), "ssid": "", "freq": None, "signal": None, "width": 20, "center": None, "_off": 0}
            nets.append(cur)
            continue
        if cur is None:
            continue
        if line.startswith("freq:"):
            cur["freq"] = int(float(line.split()[1]))
        elif line.startswith("signal:"):
            cur["signal"] = float(line.split()[1])
        elif line.startswith("SSID:"):
            cur["ssid"] = iw_name(line[5:].strip())
        elif line.startswith("capability:"):
            cur["_sec"] = {"WEP"} if "Privacy" in line else set()
        elif "Authentication suites:" in line and part in ("RSN", "WPA"):
            cur.setdefault("_sec", set()).update(iw_security(part, line.split(":", 1)[1] if part in line[:4] else line))
        elif part == "WPS" and (m := re.match(r"\* (Manufacturer|Model):\s*(.+)", line)):
            cur["_" + m.group(1).lower()] = m.group(2).strip()
        elif part == "BSS Load" and (m := re.match(r"\* (station count|channel utili[sz]ation):\s*(\d+)", line)):
            cur["clients" if m.group(1)[0] == "s" else "load"] = int(m.group(2)) if m.group(1)[0] == "s" else round(int(m.group(2)) / 2.55)
        elif m := re.match(r"(HT|VHT|HE|EHT) capabilities", line):
            cur["wifi"] = max(cur.get("wifi", 0), {"HT": 4, "VHT": 5, "HE": 6, "EHT": 7}[m.group(1)])
        elif "secondary channel offset:" in line:
            off = line.split(":", 1)[1].strip()
            cur["_off"] = 1 if off == "above" else -1 if off == "below" else 0
            if cur["_off"]:
                cur["width"] = max(cur["width"], 40)
        elif line.startswith("* channel width:") and ("80" in line or "160" in line):
            cur["width"] = 160 if "160" in line else 80
        elif line.startswith("* center freq segment 1:"):
            seg = int(line.split(":")[1])
            if seg:
                cur["_seg"] = seg
    out = []
    for n in nets:
        if not n["freq"]:
            continue
        if n["width"] >= 80 and n.get("_seg"):
            n["center"] = 5000 + 5 * n["_seg"]
        elif n["width"] == 40:
            n["center"] = n["freq"] + 10 * n["_off"]
        else:
            n["center"] = n["freq"]
        n.pop("_off", None)
        n.pop("_seg", None)
        sec = n.pop("_sec", None)
        if sec is not None:
            n["security"] = "/".join(sorted(sec - {"WEP"} or sec)) or "Open"
        maker = " ".join(dict.fromkeys(filter(None, (n.pop("_manufacturer", ""), n.pop("_model", "")))))
        if maker:
            n["maker"] = maker[:60]
        n["width_known"] = True
        out.append(n)
    return out


def parse_netsh(text: str) -> list[dict]:
    """netsh output is in the computer's language, so look at the values, not the labels."""
    nets, ssid, sec = [], "", ""
    for raw in text.splitlines():
        if ":" not in raw:
            continue
        key, val = (x.strip() for x in raw.split(":", 1))
        if re.match(r"^SSID \d+$", key):
            ssid, sec = val, ""
        elif not sec and (m := re.match(r"(WPA\d?)\b.*?(Enterprise|802\.1x)?$", val, re.I)):
            sec = m.group(1).upper() + (" Enterprise" if m.group(2) else "")
        elif not sec and re.fullmatch(r"(?i)open|öppen|öppna|abierta|ouvert|开放式?", val):
            sec = "Open"
        elif re.match(r"^BSSID \d+$", key) and re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", val, re.I):
            nets.append({"bssid": val.lower(), "ssid": ssid, "freq": None, "signal": None, "width": 20,
                         "width_known": False, "_band": None} | ({"security": sec} if sec else {}))
        elif nets and (m := re.fullmatch(r"802\.11(n|ac|ax|be)", val)):
            nets[-1]["wifi"] = {"n": 4, "ac": 5, "ax": 6, "be": 7}[m.group(1)]
        elif nets and re.fullmatch(r"\d{1,3}\s*%", val):
            nets[-1]["signal"] = int(val.rstrip("% ")) / 2 - 100  # Windows' percent back to dBm
        elif nets and re.fullmatch(r"\d+(?:[.,]\d+)?\s*GHz", val):
            nets[-1]["_band"] = 5 if val.startswith("5") else 6 if val.startswith("6") else 2
        elif nets and re.fullmatch(r"\d{1,3}", val) and nets[-1]["freq"] is None and \
                re.search(r"(?i)channel|kanal|canal|chaîne|频道|信道|قناة|चैनल", key):
            ch = int(val)
            band = nets[-1]["_band"]
            nets[-1]["freq"] = (5950 + 5 * ch) if band == 6 else wifi_freq(ch)
    for n in nets:
        n.pop("_band", None)
        n["center"] = n["freq"]
    return [n for n in nets if n["freq"]]


def scan_wifi(iface: str = "") -> list[dict]:
    if sys.platform == "win32":
        p = subprocess.run(["netsh", "wlan", "show", "networks", "mode=bssid"], capture_output=True, timeout=30,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        text = p.stdout.decode("utf-8", "replace") if b"\xef\xbf\xbd" not in p.stdout else p.stdout.decode("cp850", "replace")
        nets = parse_netsh(text)
        if not nets and p.returncode:
            raise RuntimeError("Windows could not list Wi-Fi networks: " + (text.strip().splitlines() or ["no Wi-Fi adapter?"])[-1][:200])
        return nets
    iface = iface or _iw_iface()
    if not iface:
        raise RuntimeError("No Wi-Fi adapter found on this computer")
    p = subprocess.run(["iw", "dev", iface, "scan"], capture_output=True, text=True, timeout=40)
    if p.returncode:
        err = (p.stderr or p.stdout).strip()
        if "busy" in err.lower():  # a scan is already running: use what it found last
            p = subprocess.run(["iw", "dev", iface, "scan", "dump"], capture_output=True, text=True, timeout=20)
            if not p.returncode:
                return parse_iw(p.stdout)
        if "not permitted" in err.lower():
            raise RuntimeError("Not allowed to scan for Wi-Fi (NET_ADMIN is needed)")
        if "network is down" in err.lower():
            raise RuntimeError("The Wi-Fi adapter is turned off, so it cannot scan. It only needs to be on, not connected to a network.")
        raise RuntimeError(f"Wi-Fi scan failed: {err[:200]}")
    return parse_iw(p.stdout)


# ---------- the module ----------
class Module(ModuleBase):
    def __init__(self, ctx, settings, meta):
        super().__init__(ctx, settings, meta)
        try:
            st = json.loads(ctx.db.get_meta(META) or "{}")
        except ValueError:
            st = {}
        self.wifi: list[dict] = st.get("wifi") or []
        self.wifi_ts: float | None = st.get("wifi_ts")
        self.wifi_error: str | None = None
        self.zb: dict = st.get("zb") or {}  # {"channel", "energy": {ch: %}, "ts", "found"}
        # earlier Zigbee noise scans {"ts", "channel", "energy"}: one scan is a 4-second snapshot, far too little to
        # base a channel change on
        self.zb_hist: list[dict] = st.get("zb_hist") or []
        if not self.zb_hist and self.zb.get("energy") and self.zb.get("channel") and self.zb.get("ts"):
            self.zb_hist = [{"ts": self.zb["ts"], "channel": self.zb["channel"], "energy": self.zb["energy"]}]
        self.zb_advice: dict = st.get("zb_advice") or {}  # the channel last suggested, kept unless clearly beaten
        self.zb_error: str | None = None
        self.scan_now = False
        self.busy: dict | None = None  # the scan going on, shown as a progress bar in the panel
        self.z = None        # the ZHA tools (zhalink.Zha) while running
        self.z_task = None

    # ---------- Home Assistant ----------
    def _ha(self) -> tuple[str, str] | None:
        url, token = (self.settings.get("ha_url") or "").strip().rstrip("/"), self.settings.get("ha_token") or ""
        if url and token:
            return url, token
        if HA and os.environ.get("SUPERVISOR_TOKEN"):
            return f"{SUPERVISOR}/core", os.environ["SUPERVISOR_TOKEN"]
        return None

    def _ha_get(self, path: str, timeout: float = 30, limit: int = 30_000_000):
        base, token = self._ha()
        req = urllib.request.Request(base + path, headers={"Authorization": f"Bearer {token}"})
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # Home Assistant often has its own certificate
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return json.loads(r.read(limit))

    def scan_zigbee(self) -> dict:
        """ZHA's channel and an energy scan of every Zigbee channel. Empty when ZHA is not in use."""
        if not self._ha():
            raise RuntimeError("Home Assistant is not set up: fill in its address and a token in the settings")
        entries = self._ha_get("/api/config/config_entries/entry?domain=zha", timeout=15)
        entry = next((e for e in entries if e.get("domain") == "zha" and e.get("state") == "loaded"), None)
        if not entry:
            return {"found": False, "ts": time.time()}
        try:
            diag = self._ha_get(f"/api/diagnostics/config_entry/{entry['entry_id']}", timeout=90)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise RuntimeError("Home Assistant only gives ZHA's channel scan to an administrator: add a long-lived "
                                   "token from an admin user in the module settings") from None
            raise
        energy, channel = {}, None

        def walk(o):
            nonlocal energy, channel
            if isinstance(o, dict):
                for k, v in o.items():
                    if k == "energy_scan" and isinstance(v, dict) and not energy:
                        energy = {int(c): round(float(x)) for c, x in v.items() if str(c).isdigit()}
                    elif k == "network_info" and isinstance(v, dict) and channel is None and isinstance(v.get("channel"), int):
                        channel = v["channel"]
                    else:
                        walk(v)
            elif isinstance(o, list):
                for x in o:
                    walk(x)
        walk(diag.get("data", diag))
        app = (diag.get("data", diag) or {}).get("application_state") or {}
        return {"found": True, "channel": channel, "energy": energy, "ts": time.time(),
                "counters": parse_counters(app.get("counters")), "fw": ((app.get("node_info") or {}).get("version") or "")}

    # ---------- own networks ----------
    def own_ssids(self) -> set[str]:
        own = {s.strip() for s in (self.settings.get("own_ssids") or "").split(",") if s.strip()}
        for mac in self.ctx.devices():
            t = self.ctx.traffic(mac) or {}
            if t.get("ssid"):
                own.add(str(t["ssid"]))
        return own

    def _save(self) -> None:
        self.ctx.db.set_meta(META, json.dumps({"wifi": self.wifi, "wifi_ts": self.wifi_ts, "zb": self.zb,
                                               "zb_hist": self.zb_hist, "zb_advice": self.zb_advice}))

    def _zha_url(self) -> str | None:
        ha = self._ha()
        if not ha or not self.settings.get("zha_tools", True):
            return None
        base = ha[0]
        if base == f"{SUPERVISOR}/core":
            return base.replace("http://", "ws://", 1) + "/websocket"
        return ("wss://" + base[8:] if base.startswith("https://") else "ws://" + base.split("://", 1)[-1]) + "/api/websocket"

    def _changed(self) -> None:
        self.panel_rev += 1

    def _alert(self, severity: str, title: str, detail: str, kind: str) -> None:
        self.ctx.emit("disruption", severity, title, detail, kind=kind)

    def _told_load(self):
        try:
            return json.loads(self.ctx.db.get_meta("channels.zha_told") or "{}")
        except Exception:
            return {}

    def _told_save(self, data) -> None:
        try:
            self.ctx.db.set_meta("channels.zha_told", json.dumps(data))
        except Exception:
            pass

    async def run(self) -> None:
        url = self._zha_url()
        if url:
            self.z = _zhalink().Zha(url, self._ha()[1], self.settings, self._alert, self._changed,
                                    load=self._told_load, save=self._told_save)
            self.z_task = asyncio.ensure_future(self.z.run(self.ctx.sleep))
        try:
            await self._channels()
        finally:
            if self.z:
                await self.z.close()  # also closes the network if a pairing is open (and ends ZHA's debug logging)
                self.z_task.cancel()

    async def _channels(self) -> None:
        next_wifi = 0.0
        while True:
            now, scanned = time.time(), False
            zb_every = float(self.settings.get("zigbee_every_h") or 0) * 3600
            do_wifi = self.scan_now or now >= next_wifi
            do_zb = bool(self._ha() and (self.scan_now or (zb_every and now - (self.zb.get("ts") or 0) >= zb_every)))
            steps = ([("Scanning Wi-Fi networks", 6)] if do_wifi else []) + ([("Asking ZHA for its noise scan", 15)] if do_zb else [])
            if steps:
                self.busy = {"label": steps[0][0], "step": 1, "of": len(steps), "started": now, "seconds": sum(x[1] for x in steps)}
                self._changed()
            if do_wifi:
                try:
                    self.wifi = await self.ctx.to_thread(scan_wifi, (self.settings.get("interface") or "").strip())
                    self.wifi_ts, self.wifi_error = time.time(), None
                except Exception as e:
                    self.wifi_error = str(e)[:300]
                next_wifi = time.time() + max(5.0, float(self.settings.get("wifi_every_min") or 30)) * 60
                self.panel_rev += 1
                scanned = True
            if do_zb:
                if self.busy and do_wifi:
                    self.busy |= {"label": steps[1][0], "step": 2}
                    self.panel_rev += 1
                try:
                    before = self.zb
                    self.zb = await self.ctx.to_thread(self.scan_zigbee)
                    if before.get("counters"):
                        self.zb["prev"] = {"ts": before.get("ts"), "counters": before["counters"]}
                    if self.zb.get("energy") and self.zb.get("channel"):
                        self.zb_hist = (self.zb_hist + [{"ts": self.zb["ts"], "channel": self.zb["channel"],
                                                         "energy": self.zb["energy"]}])[-ZB_HIST:]
                    self.zb_error = None
                except Exception as e:
                    self.zb_error = str(e)[:300]
                    self.zb["ts"] = time.time()  # try again at the next interval, not at once
                self.panel_rev += 1
                scanned = True
            if self.busy:
                self.busy = None
                self.panel_rev += 1
            if scanned:
                self._save()  # kept over restarts, so a restart never starts another Zigbee scan
            self.scan_now = False
            if self.wifi_error and (self.zb_error or not self._ha()):
                self.error(self.wifi_error)
            else:
                self.ok()
            for _ in range(300):  # wake up within a second for "Scan now"
                if self.scan_now:
                    break
                await self.ctx.sleep(1)

    async def action(self, action_id: str, value: str | None = None) -> str:
        if action_id == "scan":
            self.scan_now = True
            if not self.busy:  # shows at once; the scan fills in its steps when it starts
                self.busy = {"label": "Starting the scan", "step": 1, "of": 1, "started": time.time(), "seconds": 0}
                self._changed()
            return "Scan started"
        if not self.z:
            raise ValueError("The Zigbee tools need Home Assistant: turn them on in the module settings")
        if action_id == "pair":
            via = str(value or "").lower()
            await self.z.start_pairing(254, via)
            if via:
                d = self.z.devices.get(via) or {}
                return ("Zigbee is open for new devices for about 4 minutes, only through the stick" if d.get("coordinator")
                        else f"Zigbee is open for new devices for about 4 minutes, only through {d.get('name') or via}")
            return "Zigbee is open for new devices for about 4 minutes"
        if action_id == "remove":
            return await self.remove(str(value or "").lower())
        if action_id == "stop_pair":
            await self.z.end_pairing()
            return "Zigbee is closed for new devices"
        if action_id == "follow_counters":
            n = await self.z.follow_counters()
            return f"Turned on {n} counters in Home Assistant. ZHA restarts by itself within a minute."
        if action_id == "reconfigure":
            await self.z.reconfigure(str(value or "").lower())
            return "Checking. If it runs on battery, press its button now: ZHA only waits a few seconds."
        if action_id == "ping":
            r = await self.z.ping(str(value or "").lower())
            return f"{r['name']} answered in {r['ms']} ms" if r["ok"] else f"{r['name']} did not answer ({r['why']})"
        if action_id == "neighbours":
            await self.z.scan_neighbours()
            return "Neighbour scan started. It takes a few minutes."
        if action_id == "counters":
            self.scan_now = True
            if not self.busy:
                self.busy = {"label": "Starting the scan", "step": 1, "of": 1, "started": time.time(), "seconds": 0}
                self._changed()
            return "Reading the stick's counters. Takes about half a minute."
        if action_id == "forget_join":
            self.z.joins.pop(str(value or "").lower(), None)
            if not self.z.joins and self.z.pair and not self.z.pair.get("open"):
                self.z.pair = None
            self._changed()
            return "Removed from the list"
        if action_id == "clear_live":
            self.z.live.clear()
            self._changed()
            return "Cleared"
        if action_id == "clear_pair":
            self.z.joins.clear()
            if self.z.pair and not self.z.pair.get("open"):
                self.z.pair = None
            self._changed()
            return "Cleared"
        raise ValueError("This module has no such action")

    async def remove(self, what: str) -> str:
        """Two presses: the first asks, the second (within 20 s) removes. "gone" removes every long-unheard device."""
        z, now = self.z, time.time()
        gone = [d for d in z.devices.values() if not d["coordinator"] and z.gone(d)]
        if what == "gone":
            if not gone:
                raise ValueError("No device has been unheard for that long")
            if len(gone) == 1:
                what = gone[0]["ieee"]  # one device: name it
        elif what not in z.devices or z.devices[what]["coordinator"]:
            raise ValueError("ZHA does not know that device")
        p = z.rm_pending
        if not p or p["what"] != what or now - p["t"] > RM_WAIT:
            z.rm_pending = {"what": what, "t": now}
            self._changed()
            asyncio.get_running_loop().call_later(RM_WAIT + 1, self._changed)  # the button turns back by itself
            if what == "gone":
                return (f"Press Confirm removal within {RM_WAIT} seconds to remove {len(gone)} devices from ZHA. "
                        "Their entities in Home Assistant go too.")
            return (f"Press Confirm removal within {RM_WAIT} seconds to remove {z.devices[what]['name']} from ZHA. "
                    "Its entities in Home Assistant go too, and automations that use them stop working.")
        z.rm_pending = None
        if what == "gone":
            done = 0
            for d in gone:
                try:
                    await z.remove(d["ieee"])
                    done += 1
                except Exception:
                    pass
            return _count(done, "1 device was removed from ZHA", "{} devices were removed from ZHA") + \
                ("" if done == len(gone) else f". {len(gone) - done} could not be removed: try again")
        name = await z.remove(what)
        return f"{name} was removed from ZHA. To use it again: reset it, then press Add a Zigbee device."

    def action_options(self, action_id: str):
        if action_id == "ping" and self.z:
            return ping_options(self.z)
        if action_id == "reconfigure" and self.z:
            return [{"value": d["ieee"], "label": d["name"]} for d in
                    sorted(list(self.z.devices.values()), key=lambda d: name_key(d["name"])) if not d["coordinator"]]
        return None

    # ---------- analysis ----------
    def analyse(self) -> dict:
        own = self.own_ssids()
        nets, hidden = [], []       # hidden: nameless ones from the home's own routers, the same radio as their other networks
        for n in self.wifi:
            if strength(n.get("signal")) == 0 and n.get("ssid") not in own:
                continue
            band = 2 if n["freq"] < 3000 else 5 if n["freq"] < 5925 else 6
            nets.append(n | {"band": band, "own": n.get("ssid") in own, "chan": wifi_chan(n["freq"]) if band != 6 else (n["freq"] - 5950) // 5,
                             "range": (n["center"] - n["width"] / 2, n["center"] + n["width"] / 2)})
            if not n.get("ssid") and self._near(n["bssid"]):
                hidden.append(nets.pop() | {"own": True})
        zb_ch = self.zb.get("channel") if self.zb.get("found") else None
        energy = {int(k): v for k, v in (self.zb.get("energy") or {}).items()}
        typical, samples = zb_typical(self.zb_hist)
        findings = []  # (state, label, value parts)

        def wifi_on_zb(ch: int, only_own: bool = False):
            r = (zb_freq(ch) - 1, zb_freq(ch) + 1)
            return [n for n in nets if n["band"] == 2 and overlap(n["range"], r) > 0 and (n["own"] or not only_own)]

        # Zigbee
        if zb_ch:
            hits = wifi_on_zb(zb_ch)
            own_hits = [n for n in hits if n["own"]]
            e = energy.get(zb_ch)
            ble = [c for c, f in BLE_ADV.items() if abs(f - zb_freq(zb_ch)) <= 2]
            worst = max([strength(n["signal"]) + (1 if n["own"] else 0) for n in hits] + [0])
            # The noise measured on the network's own channel includes the network's own traffic, so it says
            # little about interference: the state comes from the Wi-Fi seen on the channel.
            state = "down" if worst >= 4 else "degraded" if worst >= 2 or ble else "up"
            parts = [f"channel {zb_ch}"] + ([f"activity {e} %, your own Zigbee traffic included"] if e is not None else [])
            for ssid, ch in sorted({(n["ssid"], n["chan"]) for n in own_hits}):
                parts.append(f"your Wi-Fi {ssid} on channel {ch} overlaps")
            others = len({n["bssid"] for n in hits if not n["own"]})
            if others:
                parts.append("1 other Wi-Fi network overlaps" if others == 1 else f"{others} other Wi-Fi networks overlap")
            if ble:
                parts.append(f"shares the air with Bluetooth advertising channel {ble[0]}")
            if not own_hits and not others and not ble:
                parts.append("no Wi-Fi on this channel")
            findings.append((state, "Zigbee (ZHA)", parts))
        elif self.zb.get("found") is False:
            findings.append(("", "Zigbee", ["ZHA is not set up in Home Assistant"]))

        # own Wi-Fi networks, one row per name and band
        seen = {}
        for n in sorted(nets, key=lambda x: -(x["signal"] or -100)):
            if n["own"] and (n["ssid"], n["band"], n["chan"]) not in seen:
                seen[(n["ssid"], n["band"], n["chan"])] = n
        for (ssid, band, ch), n in seen.items():
            others = [o for o in nets if o["band"] == band and not o["own"] and overlap(o["range"], n["range"]) > 0]
            mine = [o for o in nets if o["band"] == band and o["own"] and o["bssid"] != n["bssid"]
                    and o["chan"] != n["chan"] and overlap(o["range"], n["range"]) > 0]
            co = [o for o in others if o["chan"] == n["chan"]]
            part = [o for o in others if o["chan"] != n["chan"]]
            strong = [o for o in others if strength(o["signal"]) >= 2]
            parts = [f"channel {ch}", f"{n['width']} MHz" if n.get("width_known") else "width unknown"]
            if part:
                parts.append("1 network partly overlaps" if len(part) == 1 else f"{len(part)} networks partly overlap")
            if co:
                parts.append("1 network on the same channel" if len(co) == 1 else f"{len(co)} networks on the same channel")
            for o_ssid, o_ch in sorted({(o["ssid"], o["chan"]) for o in mine}):
                parts.append(f"overlaps your own {o_ssid} on channel {o_ch}")
            covers_zb = band == 2 and zb_ch and overlap(n["range"], (zb_freq(zb_ch) - 1, zb_freq(zb_ch) + 1)) > 0
            if covers_zb:
                parts.append(f"covers your Zigbee channel {zb_ch}")
            if band == 2 and n["width"] >= 40:
                parts.append("40 MHz on 2.4 GHz takes most of the band")
            if not others and not mine:
                parts.append("no overlap")
            state = "down" if mine or covers_zb or len([o for o in part if strength(o["signal"]) >= 2]) >= 2 else \
                "degraded" if strong or (band == 2 and n["width"] >= 40) else "up"
            findings.append((state, f"{ssid} ({'2.4' if band == 2 else band} GHz)", parts))

        # suggestions
        tips = []
        advice = None
        if zb_ch:
            def zb_cost(ch):
                # Typical noise over many scans, never from scans made while the network was on that channel (its
                # own traffic counts as noise there). Your own Wi-Fi is left out: moving it is far easier.
                cost = typical.get(ch, 0)
                for n in (x for x in wifi_on_zb(ch) if not x["own"]):
                    cost += (10, 20, 35)[strength(n["signal"]) - 1] if strength(n["signal"]) else 0
                if any(abs(f - zb_freq(ch)) <= 2 for f in BLE_ADV.values()):
                    cost += 5
                return cost + (3 if ch == 26 else 0)  # some Zigbee radios send weaker on 26
            known = [c for c in ZB_CHANNELS if c in typical]
            enough = len(self.zb_hist) >= ZB_MIN_SCANS and \
                self.zb_hist[-1]["ts"] - self.zb_hist[0]["ts"] >= ZB_MIN_DAYS * 86400
            if known and enough:
                best = min(known, key=lambda c: (zb_cost(c), c not in (15, 20, 25)))
                prev = self.zb_advice.get("channel")
                if prev in known and prev != zb_ch and zb_cost(prev) - zb_cost(best) < 15:
                    best = prev  # keep the earlier advice unless another is clearly better
                # Changing the Zigbee channel costs a lot: sleeping battery sensors miss the change and stay
                # behind. So only when the channel is bad over many days and another is much better.
                if best != zb_ch and zb_cost(zb_ch) >= 60 and zb_cost(zb_ch) - zb_cost(best) >= 40:
                    advice = best
                    tips.append(f"Zigbee: over {samples.get(best, 0)} scans, channel {best} has been much quieter than "
                                f"{zb_ch}. Changing the Zigbee channel is a last resort: battery sensors are often "
                                "asleep when the change is sent, stay on the old channel and must be woken (press "
                                "their button or reinsert the battery) or paired again. Try moving your Wi-Fi first.")
        for (ssid, band, ch), n in seen.items():
            if band == 2:
                def cost(c):
                    r = (wifi_freq(c) - 10, wifi_freq(c) + 10)
                    x = sum((5, 15, 30)[strength(o["signal"]) - 1] for o in nets if o["band"] == 2 and o["bssid"] != n["bssid"]
                            and o["ssid"] != ssid and strength(o["signal"]) and overlap(o["range"], r) > 0)
                    if zb_ch and overlap(r, (zb_freq(zb_ch) - 1, zb_freq(zb_ch) + 1)) > 0:
                        x += 40
                    return x
                best = min(WIFI24_BEST, key=cost)
                if ch not in WIFI24_BEST or cost(ch) - cost(best) >= 20:
                    tips.append(f"{ssid}: Wi-Fi channel {best} on 2.4 GHz has less overlap than {ch}"
                                + (f" and keeps clear of Zigbee {zb_ch}" if zb_ch else "") + ". Change it in the router's Wi-Fi settings.")
                if n["width"] >= 40:
                    tips.append(f"{ssid}: use 20 MHz on 2.4 GHz. 40 MHz covers most of the band and every Zigbee channel nearby.")
            elif band == 5:
                def used(b):
                    return sum((5, 15, 30)[strength(o["signal"]) - 1] for o in nets if o["band"] == 5 and o["ssid"] != ssid
                               and strength(o["signal"]) and b[0] - 2 <= o["chan"] <= b[1] + 2)
                mine_b = next((b for b in WIFI5_BLOCKS if b[0] <= ch <= b[1]), None)
                best = min(WIFI5_BLOCKS, key=lambda b: (used(b), b[0] in DFS))
                if mine_b and used(mine_b) - used(best) >= 20:
                    tips.append(f"{ssid}: channels {best[0]}–{best[1]} on 5 GHz are less used than {mine_b[0]}–{mine_b[1]}"
                                + (" (radar channels: the router may wait a minute before it starts)" if best[0] in DFS else "") + ".")
        if advice != self.zb_advice.get("channel"):
            self.zb_advice = {"channel": advice, "ts": time.time()} if advice else {}
            try:
                self._save()
            except Exception:
                pass
        if zb_ch:
            days = round((self.zb_hist[-1]["ts"] - self.zb_hist[0]["ts"]) / 86400) if self.zb_hist else 0
            tips.append(f"Zigbee noise: {len(self.zb_hist)} scans over {days} days. NetMaster only suggests another "
                        f"Zigbee channel after at least {ZB_MIN_SCANS} scans over {ZB_MIN_DAYS} days, compares the "
                        "typical noise, and never uses the noise on the channel the network is on: there the network's "
                        "own traffic counts as noise.")
        return {"nets": nets, "hidden": hidden, "zb": zb_ch, "energy": energy, "typical": typical, "advice": advice,
                "findings": findings, "tips": tips}

    # ---------- for other modules ("zigbee" and "wifi_scan") ----------
    def zigbee_channel(self) -> int | None:
        try:
            return int(self.zb["channel"]) if self.zb.get("found") else None
        except (KeyError, TypeError, ValueError):
            return None

    def contribute(self) -> dict[str, list[dict]] | None:
        """For the check of the whole network: how the Zigbee channel is doing."""
        if not self.zb.get("found") or not self.wifi:
            return None
        a = self.analyse()
        st, label, parts = next(f for f in a["findings"] if f[1] == "Zigbee (ZHA)")
        zb = [{"area": "channels", "label": label, "value": " · ".join(parts), "state": "up", "good": True}] if st == "up" else []
        return {"wifi_advice": zb + [{"area": "channels", "label": f"Zigbee channel {a['zb']} → {a['advice']}", "value": t, "state": "degraded"}
                                     for t in a["tips"] if a["advice"] and t.startswith("Zigbee: over")]}

    def scan_wifi(self) -> list[dict]:
        """Scans now. Blocking."""
        return scan_wifi()

    # ---------- what the page shows ----------
    def status(self) -> dict:
        rows = []
        if self.wifi_ts:
            rows.append({"label": "Wi-Fi", "value": f"{len(self.wifi)} networks found", "state": "up"})
        if self.wifi_error:
            rows.append({"label": "Wi-Fi", "value": self.wifi_error, "state": "down"})
        if self.zb_error:
            rows.append({"label": "Zigbee", "value": self.zb_error, "state": "down"})
        elif self.zb.get("found"):
            rows.append({"label": "Zigbee (ZHA)", "value": f"channel {self.zb.get('channel')}", "state": "up"})
        return {"rows": rows}

    def panel(self) -> dict | None:
        p = self._channels_panel() | {"id": "channels", "place": "network/wifi", "place_label": "Wi-Fi", "wide": True,
                                      "actions": [{"id": "scan", "label": "Scan now"}]}
        # "panels" (NetMaster 0.2.18+): the channels and the Zigbee tools as separate boxes under Network, the
        # Zigbee devices under Devices. Older versions only read the top level and show the channels on the Overview.
        try:
            z = zha_panels(self.z) if self.z else []
            stick = [stick_panel(self.z, self.zb, self.busy)] if self.z and self.z.state == "ready" else []
        except Exception as e:  # never let the Zigbee boxes vanish without a word
            row = [{"label": "Error", "value": f"{type(e).__name__}: {e}"[:300], "state": "down"}]
            z, stick = [{"id": "zigbee", "place": "network/zigbee", "place_label": "Zigbee", "title": "Zigbee (ZHA)", "rows": row,
                         "note": "Something went wrong when drawing this box. Restarting NetMaster usually helps."},
                        {"id": "zigbee-devices", "place": "devices/zigbee", "place_label": "Zigbee", "title": "Zigbee devices", "rows": row}], []
        return p | {"panels": z[:2] + stick + z[2:] + [p]}

    def _channels_panel(self) -> dict:
        if not self.wifi and not self.zb and not self.wifi_error and not self.zb_error:
            return {"title": "Wi-Fi and Zigbee channels", "note": "The first scan runs shortly.", "progress": self.busy}
        a = self.analyse()
        rows = [{"label": label, "value": " · ".join(parts), "state": st} for st, label, parts in a["findings"]]
        if self.wifi_error:
            rows.append({"label": "Wi-Fi", "value": self.wifi_error, "state": "down"})
        if self.zb_error:
            rows.append({"label": "Zigbee", "value": self.zb_error, "state": "down"})
        elsewhere = bool(self.ctx.providers("network_check"))   # what to change is said in one place, not two
        rows += [{"label": "Tip", "value": t, "state": ""} for t in a["tips"] if not elsewhere or t.startswith("Zigbee")]
        when = [f"Wi-Fi scanned {time.strftime('%H:%M', time.localtime(self.wifi_ts))}" if self.wifi_ts else "",
                f"Zigbee scanned {time.strftime('%Y-%m-%d %H:%M', time.localtime(self.zb['ts']))}" if self.zb.get("found") and self.zb.get("ts") else ""]
        return {"title": "Wi-Fi and Zigbee channels", "subtitle": " · ".join(w for w in when if w),
                "rows": rows, "sections": [{"id": "spectrum", "title": "Channels", "open": True, "view": "spectrum", **self._spectrum(a)}], "progress": self.busy,
                "note": "Measured where NetMaster's computer stands. Teal: your Wi-Fi. Grey: neighbours. Orange: Zigbee "
                        "(bars show the typical noise ZHA measured per channel over many scans; your own channel has no bar, since its own traffic would count as noise). Blue ticks: Bluetooth advertising channels. "
                        "Red: overlaps with yours."}

    def _near(self, bssid: str) -> dict | None:
        """The home's own router behind a network. Its networks have nearly the same address as the router itself:
        another last part, or a marked first one."""
        mac = [int(x, 16) for x in bssid.split(":")]
        for m, d in self.ctx.devices().items():
            try:
                o = [int(x, 16) for x in m.split(":")]
            except ValueError:
                continue
            if len(o) == 6 and o[1:5] == mac[1:5] and abs(o[5] - mac[5]) <= 8:
                return d
        return None

    def _who(self, n: dict, nets: list[dict], radios: list[dict]) -> str:
        """Which router a network comes from: one of the home's own, or the maker when it is someone else's."""
        mac = [int(x, 16) for x in n["bssid"].split(":")]
        hosts = {r["host"]: r["name"] for r in radios if r.get("host")}
        if d := self._near(n["bssid"]):
            return hosts.get(d.get("ip")) or d.get("name") or d.get("hostname") or d.get("vendor") or ""
        if n["own"]:
            same = lambda x: x.get("ssid") == n["ssid"] and str(x.get("now") or x.get("channel")) == str(n["chan"])
            mine = {r["name"] for r in radios if same(r)}
            if len(mine) == 1 and sum(x["ssid"] == n["ssid"] and x["chan"] == n["chan"] for x in nets) == 1:
                return mine.pop()
        if n.get("maker"):
            return n["maker"]
        try:                                            # a marked first part hides the maker, without the mark it is known
            return self.ctx._m.inventory.oui.lookup(":".join([f"{mac[0] & ~2:02x}", *n["bssid"].split(":")[1:]])) or ""
        except Exception:
            return ""

    def _spectrum(self, a: dict) -> dict:
        """What the picture of the channels needs (drawn by web.js, so it fits any size)."""
        radios = []
        for m in dict.fromkeys([*self.ctx.providers("wifi"), *self.ctx.providers("router")]):
            try:
                radios += m.wifi_settings() if hasattr(m, "wifi_settings") else []
            except Exception:
                pass                                    # only the router's name would be missing
        zr = (zb_freq(a["zb"]) - 1, zb_freq(a["zb"]) + 1) if a["zb"] else None
        own = [n for n in a["nets"] if n["own"]]
        nets = []
        for n in [*a["nets"], *a["hidden"]]:
            level = strength(n["signal"])
            clash = sorted({m["ssid"] or "?" for m in own if m["bssid"] != n["bssid"] and overlap(n["range"], m["range"]) > 0}) if not n["own"] and level >= 2 else []
            zb = bool(zr and n["band"] == 2 and overlap(n["range"], zr) > 0)
            nets.append({"id": n["bssid"], "ssid": n["ssid"], "band": n["band"], "ch": n["chan"], "lo": n["range"][0], "hi": n["range"][1],
                         "own": n["own"], "signal": n["signal"], "level": level, "width": n["width"] if n.get("width_known") else None,
                         "router": self._who(n, a["nets"], radios), "clash": clash, "zigbee": zb, "bad": bool(clash) or (n["own"] and zb)}
                        | {k: n[k] for k in ("security", "wifi", "clients", "load") if n.get(k) is not None})
        noise = {ch: None if ch == a["zb"] else a["typical"].get(ch, a["energy"].get(ch)) for ch in ZB_CHANNELS}
        return {"nets": nets, "zigbee": {"channel": a["zb"], "noise": noise}}


# ---------- the ZHA tools in the panel ----------
_ZL = None


def _zhalink():
    """zhalink.py beside this file, loaded once per load of this file. Never an older copy from sys.modules:
    after an update while NetMaster runs, the new module.py must not use the old zhalink.py."""
    global _ZL
    if _ZL is None:
        import importlib.util
        from pathlib import Path
        spec = importlib.util.spec_from_file_location("netmaster_module_channels_zhalink", Path(__file__).with_name("zhalink.py"))
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
        _ZL = mod
    return _ZL


def _t(ts: float | None, secs: bool = False) -> str:
    if not ts:
        return "never"
    lt = time.localtime(ts)
    if time.strftime("%Y-%m-%d", lt) == time.strftime("%Y-%m-%d"):
        return time.strftime("%H:%M:%S" if secs else "%H:%M", lt)
    return time.strftime("%Y-%m-%d %H:%M", lt)


ROLE = {"Coordinator": "coordinator", "Router": "router", "EndDevice": "end device"}
SIGNAL_WORD = {"up": "good", "degraded": "okay", "down": "weak"}
STATUS_WORD = {"up": "OK", "degraded": "needs a look", "down": "not working", "": "not in use"}
# The device table: the first ones are shown unless the user picks others under Columns (as for network devices).
DEVICE_COLUMNS = [{"id": "status", "label": "Status"}, {"id": "type", "label": "Type"}, {"id": "model", "label": "Model"},
                  {"id": "battery", "label": "Battery"}, {"id": "signal", "label": "Signal", "first": -1},
                  {"id": "heard", "label": "Last contact", "first": -1}, {"id": "via", "label": "Connected via"},
                  {"id": "children", "label": "Devices under it"},
                  {"id": "maker", "label": "Maker", "default": False}, {"id": "power", "label": "Power source", "default": False},
                  {"id": "lqi", "label": "LQI", "default": False}, {"id": "rssi", "label": "RSSI", "default": False},
                  {"id": "neighbors", "label": "Neighbours", "default": False},
                  {"id": "entities", "label": "Entities", "default": False},
                  {"id": "ieee", "label": "IEEE address", "default": False},
                  {"id": "nwk", "label": "Network address", "default": False},
                  {"id": "quirk", "label": "Quirk", "default": False}]


def children_cell(kids: dict, d: dict):
    """How many devices connect directly through a router: a router that is full lets no new device in through it.
    Zigbee does not tell how many fit, so only the count (from ZHA's last neighbour scan) is shown."""
    if d.get("type") != "Router":
        return ""
    if not kids:  # no neighbour scan yet: a 0 would be a guess
        return {"text": "not scanned yet", "tip": "no neighbour scan yet: press Scan neighbours under Network → Zigbee"}
    names = sorted(kids.get(d["ieee"], []), key=name_key)
    if not names:
        return {"text": "0", "tip": "no device connects directly through it"}
    return {"text": str(len(names)), "tip": f"directly under it: {', '.join(names)} · "
            "Zigbee does not tell how many fit: many bulbs and plugs take only a handful"}


def _nwk(v) -> str:
    try:
        return f"0x{int(v):04X}"
    except (TypeError, ValueError):
        return str(v or "")


def info_cells(d: dict) -> dict:
    """The columns that show ZHA's own facts about a device (hidden until the user picks them)."""
    pw = d.get("power") or ""
    pw = "mains power" if "Mains" in pw else "battery" if "Battery" in pw else pw  # ZHA's words, in the user's language
    return {"model": d.get("model") or "", "maker": d.get("manuf") or "", "power": pw,
            "lqi": "" if d.get("lqi") is None else str(d["lqi"]), "rssi": "" if d.get("rssi") is None else f"{d['rssi']} dBm",
            "neighbors": "" if not d.get("neighbors") else str(d["neighbors"]),
            "entities": str(len(d.get("entities") or [])) if d.get("entities") else "",
            "ieee": d.get("ieee") or "", "nwk": _nwk(d.get("nwk")), "quirk": d.get("quirk") or ""}


_AAO = str.maketrans({"å": "{", "ä": "|", "æ": "|", "ö": "}", "ø": "}"})  # the three characters after z


def name_key(name: str) -> str:
    """Alphabetical, case ignored, with å ä ö after z as in Swedish (and Finnish, Danish, Norwegian)."""
    return str(name or "").casefold().translate(_AAO)


def _raw(d: dict) -> str:
    keys = ("name", "model", "manuf", "ieee", "nwk", "type", "power", "quirk", "lqi", "rssi", "neighbors")
    return "\n".join(f"{k}: {d.get(k)}" for k in keys if d.get(k) not in (None, ""))


def device_checks(z, ieee: str, since: float | None, battery_hint=None) -> list[dict]:
    """After pairing: does the device really work? OK, warning, error or unknown per point."""
    d = z.devices.get(ieee)
    if not d:
        return [{"label": "Check", "value": "waiting for ZHA to list the device", "state": ""}]
    batt_dev = "Mains" not in d["power"] if d["power"] else bool(battery_hint)
    rows = []
    known = d["model"] and d["manuf"] and not str(d["model"]).startswith("unk_") and not str(d["manuf"]).startswith("unk_")
    rows.append({"label": "Model", "value": f"{d['model']} ({d['manuf']})" if known else
                 "model or maker was not read: the interview did not finish, pair it again close to the coordinator",
                 "state": "up" if known else "down"})
    n = len(d["entities"])
    rows.append({"label": "Entities", "value": ("1 created" if n == 1 else f"{n} created") if n else
                 "none were created: ZHA may not support this model", "state": "up" if n else "down"})
    good, total = z.values(ieee)
    if total and good == total:
        rows.append({"label": "Values", "value": "every entity has a value", "state": "up"})
    elif total:
        rows.append({"label": "Values", "value": f"{good} of {total} have a value" +
                     (" · battery devices often wait until their first report" if batt_dev else ""),
                     "state": "" if batt_dev else "degraded"})
    if d["seen"] and since and d["seen"] >= since - 5:
        rows.append({"label": "Heard", "value": f"heard {_t(d['seen'], True)}", "state": "up"})
    else:
        rows.append({"label": "Heard", "value": "not heard since pairing yet" +
                     (" · it is probably asleep" if batt_dev else ""), "state": "" if batt_dev else "degraded"})
    sig = signal_state(d)
    rows.append({"label": "Signal", "value": signal_text(d) or "not measured yet", "state": sig})
    if batt_dev:
        b = z.battery(ieee)
        rows.append({"label": "Battery", "value": f"battery {b} %" if b is not None else "not reported yet",
                     "state": ("down" if b < 10 else "degraded" if b < 20 else "up") if b is not None else ""})
    r = z.reconf if z.reconf and z.reconf["ieee"] == ieee else None
    if r and since and r["start"] < since - 5:
        r = None  # a check from before this pairing says nothing about the device now
    if ieee in z.noconf and not (r and r["running"]):
        rows.append({"label": "Reporting", "value": "not set up: it left and joined again, and ZHA did not set it up a second "
                     "time · press its button, then Check configuration", "state": "down",
                     "actions": [{"id": "reconfigure", "label": "Check configuration", "value": ieee}]})
        return rows
    rows.append(reconf_row(r, batt_dev) if r else {"label": "Reporting", "value": "not checked: press Check configuration", "state": "",
                                         "actions": [{"id": "reconfigure", "label": "Check configuration", "value": ieee}]})
    return rows


def reconf_row(r, battery=None) -> dict:
    binds_bad = [c for c, ok in r["binds"] if not ok]
    rep_bad = [f"{c}: {', '.join(b)}" for c, _, b in r["reports"] if b]
    nb, nr = len(r["binds"]), sum(n for _, n, _ in r["reports"])
    parts = ["1 binding" if nb == 1 else f"{nb} bindings", "1 reported value" if nr == 1 else f"{nr} reported values"]
    if binds_bad:
        parts.append("failed bindings: " + ", ".join(binds_bad))
    if rep_bad:
        parts.append("failed reporting: " + "; ".join(rep_bad))
    if r["running"] and not r.get("failed"):
        parts = ["checking… wake a battery device by pressing its button"] + (parts if r["binds"] or r["reports"] else [])
        state = ""
    elif r.get("lost"):
        parts, state = ["the connection to Home Assistant closed during the check"], "degraded"
    elif r.get("failed") or not r["binds"] and not r["reports"]:
        # ZHA first asks the device everything again; with no answer it keeps the device as it was and ends the check
        parts = ["no answer: the device was asleep or out of reach. ZHA kept it as it was, nothing was lost"]
        parts.append("press its button, then Check again within a few seconds" if battery is not False else
                     "check that it has power and is within reach, then Check again")
        state = "degraded"
    else:
        state = "down" if binds_bad or rep_bad else "up"
    detail = "\n".join([f"bind {c}: {'ok' if ok else 'FAILED'}" for c, ok in r["binds"]] +
                        [f"reporting {c}: {n} values" + (f", failed: {', '.join(b)}" if b else "") for c, n, b in r["reports"]])
    return {"label": "Reporting", "value": " · ".join(parts), "state": state, "detail": detail or None,
            "actions": [{"id": "reconfigure", "label": "Check again", "value": r["ieee"]}] if not r["running"] else None}


def signal_state(d) -> str:
    lqi, rssi = d.get("lqi"), d.get("rssi")
    if lqi is None and rssi is None:
        return ""
    if (lqi is not None and lqi < 50) or (rssi is not None and rssi < -90):
        return "down"
    if (lqi is not None and lqi < 100) or (rssi is not None and rssi < -80):
        return "degraded"
    return "up"


def signal_text(d) -> str:
    parts = []
    if d.get("lqi") is not None:
        parts.append(f"LQI {d['lqi']}")
    if d.get("rssi") is not None:
        parts.append(f"RSSI {d['rssi']} dBm")
    return " · ".join(parts)


STEPS = (("found", "Found"), ("interview", "Interview"), ("configured", "Configured"))


def join_rows(z, j) -> list[dict]:
    st, now = j["steps"], time.time()
    title = j["name"] or (f"{j['manuf']} {j['model']}".strip() if j["model"] else j["ieee"])
    parts = []
    prev = None
    for k, label in STEPS:
        if k in st:
            parts.append(f"{label} {_t(st[k], True)}" if prev is None else f"{label} after {max(0, round(st[k] - prev))} s")
            prev = st[k]
    if j.get("was_removed"):
        parts.append("removed earlier, now paired again")
    elif j.get("after_check"):
        parts.append("the same device: it woke up and joined again after the check that got no answer")
    elif j["known"]:
        parts.append("already known: it joined again")
    state = {"running": "", "stuck": "down", "checking": "up", "done": "up"}[j["result"]]
    if j["result"] == "running":
        nxt = next((k for k, _ in STEPS if k not in st), "")
        parts.append({"interview": "waiting for the interview…", "configured": "waiting for the configuration…"}.get(nxt, "finishing…"))
        if j.get("now"):
            parts.append(j["now"])
    rows = [{"label": title, "value": " · ".join(parts), "state": state, "key": f"join-{j['ieee']}",
             "detail": f"ieee: {j['ieee']}\nmodel: {j['model'] or '?'}\nmaker: {j['manuf'] or '?'}\n"
                       f"ZHA status: {j['status'] or '?'}\nbattery: {'yes' if j['battery'] else 'no' if j['battery'] is False else '?'}"}]
    if j["result"] == "stuck":
        rows += stuck_rows(z, j)
    elif j["result"] in ("checking", "done"):
        checks = device_checks(z, j["ieee"], j.get("done"), j.get("battery"))
        if any(c["state"] == "down" for c in checks):
            rows[0]["state"] = "down"
        elif any(c["state"] == "degraded" for c in checks):
            rows[0]["state"] = "degraded"
        rows += [c | {"key": f"join-{j['ieee']}-{c['label']}", "sub": True} for c in checks]
    return rows


def stuck_rows(z, j) -> list[dict]:
    st = j["steps"]
    wait = round(z.step_limit(j))
    if j["why"] == "lost":
        fact, guess, nxt = "the connection to Home Assistant closed during pairing", "", "start pairing again"
    elif j["why"] == "zha":
        fact, guess, nxt = "ZHA restarted during pairing", "", "start pairing again when ZHA is running"
    elif "interview" not in st:
        fact = f"it joined but did not answer the interview within {wait} s"
        guess = "a battery device fell asleep, or it is too far from the coordinator or a router"
        nxt = "press its button every few seconds while pairing, or reset it and pair it close to the coordinator"
    else:
        fact = f"the interview finished{(' (' + j['model'] + ')') if j['model'] else ''}, but the configuration did not within {wait} s"
        guess = "the device fell asleep, or ZHA does not fully support this model"
        nxt = "wake it and press Check configuration, or reset it and pair it again"
    rows = [{"label": "What happened", "sub": True, "value": fact, "state": "down", "key": f"join-{j['ieee']}-fact"}]
    if guess:
        rows.append({"label": "Likely cause", "sub": True, "value": guess, "state": "", "key": f"join-{j['ieee']}-guess"})
    act = [{"id": "reconfigure", "label": "Check configuration", "value": j["ieee"]}] if "interview" in st and j["ieee"] in z.devices else None
    rows.append({"label": "Next step", "sub": True, "value": nxt, "state": "", "key": f"join-{j['ieee']}-next", "actions": act})
    return rows


# Adding a device, step by step. The whole way (what the person does, then what ZHA does) shows as one row of steps;
# each device that joined is one line with its own steps, opened for the checks and what to do next.
FLOW = ("Reset the device", "Open for new devices", "Found", "Interview", "Configured", "Checked")


def join_card(z, j) -> dict:
    """One device that joined: its steps, one short status, and (when opened) the checks or what went wrong."""
    st = j["steps"]
    name = j["name"] or (f"{j['manuf']} {j['model']}".strip() if j["model"] else j["ieee"])
    nxt = next((k for k, _ in STEPS if k not in st), "")
    steps = [{"label": label, "st": "done" if k in st else
              ("fail" if j["result"] == "stuck" else "now") if k == nxt else "todo",
              "time": _t(st[k], True) if k in st else ""} for k, label in STEPS]
    rows, state, status, status_label = [], "", "", ""
    if j["result"] == "running":
        status = {"found": "waiting for it to answer…", "interview": "waiting for the interview…",
                  "configured": "waiting for the configuration…"}.get(nxt, "finishing…")
        if j.get("now"):
            status += " · " + j["now"]
        check = "todo"
    elif j["result"] == "stuck":
        rows, state, check = stuck_rows(z, j), "down", "todo"
        status = {"lost": "pairing ended early", "zha": "pairing ended early"}.get(j["why"]) or \
            ("stopped before the interview" if "interview" not in st else "stopped before the configuration")
    else:
        rows = device_checks(z, j["ieee"], j.get("done"), j.get("battery"))
        bad = [c for c in rows if c["state"] == "down"] or [c for c in rows if c["state"] == "degraded"]
        state = bad[0]["state"] if bad else "up"
        check = ("now" if j["result"] == "checking" else "done") if not bad else "warn" if state == "degraded" else "fail"
        status = bad[0]["value"] if bad else "checking that it works…" if j["result"] == "checking" else "works"
        status_label = bad[0]["label"] if bad else ""
    steps.append({"label": "Checked", "st": check, "time": ""})
    kind = "removed earlier, now paired again" if j.get("was_removed") else \
        "the same device: it woke up and joined again after the check that got no answer" if j.get("after_check") else \
        "already known: it joined again" if j["known"] else "new device"
    started = min(st.values()) if st else None
    return {"key": j["ieee"], "name": name, "state": state, "status": status, "status_label": status_label, "kind": kind, "time": _t(started, True),
            "steps": steps, "rows": rows,
            "detail": f"ieee: {j['ieee']}\nmodel: {j['model'] or '?'}\nmaker: {j['manuf'] or '?'}\n"
                      f"ZHA status: {j['status'] or '?'}\nbattery: {'yes' if j['battery'] else 'no' if j['battery'] is False else '?'}",
            "actions": [{"id": "forget_join", "label": "Remove from this list", "value": j["ieee"], "icon": "close"}]}


def pair_flow(z, cards: list[dict]) -> dict:
    """Where in adding a device we are: the steps, the one that is now, and what to do."""
    p, now = z.pair, time.time()
    open_now = bool(p and p.get("open"))
    st, who, c = ["todo"] * len(FLOW), "", None
    since = (p or {}).get("start", 0) - 5
    first = lambda j: min(j["steps"].values() or [now])  # when it joined
    # the device being added now, else the last one that joined during this pairing
    this = sorted((j for j in z.joins.values() if first(j) >= since), key=first) if p else []
    j = next((j for j in reversed(this) if j["result"] == "running"), None) or (this[-1] if this else None)
    c = next((c for c in cards if j and c["key"] == j["ieee"]), None)
    state = ""
    if c:
        st[0] = st[1] = "done"
        for i, s in enumerate(c["steps"]):
            st[2 + i] = s["st"]
        who = c["name"]
        if "fail" in st:
            state, msg = "down", "Open it below to see why and what to do."
        elif st[-1] == "warn":
            state, msg = "degraded", "Joined, but needs a look. Open it below for more."
        elif st[-1] == "done":
            state, msg = "up", "Added and works." + (" You can add another device now." if open_now else "")
        elif st[-1] == "now":
            msg = "Added. Checking that it works…"
        else:
            msg = "Press its button every few seconds if it runs on battery." if open_now else ""
    elif open_now:
        st[0], st[1], st[2] = "done", "done", "now"
        msg = ("Waiting for the device. Reset it now if you have not (see its manual, often hold its button until its "
               "light blinks), and keep it close.")
        if p.get("knock"):
            msg = "Something reached the stick: see What ZHA did below."
        elif now - p["start"] >= 45:
            msg = "Nothing new has reached ZHA yet. Check that the device is in pairing mode: often its light blinks."
    elif p and p.get("ended") in ("time", "stopped", "lost", "zha") and now - p["start"] >= 45:
        st[0], st[1], st[2], state = "done", "done", "fail", "down"
        msg = {"lost": "Pairing ended early: the connection to Home Assistant closed. Press Add a Zigbee device again.",
               "zha": "Pairing ended early: ZHA restarted. Press Add a Zigbee device again when ZHA is running."}.get(
            p["ended"], "No new device reached ZHA. Reset it again, keep it within a metre or two of the stick, choose "
                        "only through the stick and press Add a Zigbee device. A fresh battery helps if it still does not join.")
    else:
        st[0] = "now"
        msg = ("Reset the device (see its manual, often hold its button until its light blinks), then press Add a Zigbee "
               "device. Each step shows here as it happens, and the device is checked afterwards.")
    steps = [{"label": label, "st": s} for label, s in zip(FLOW, st)]
    # while it waits for a device, and when none came: why it takes a while, and what to try
    waiting = not c and (open_now or st[2] == "fail")
    at = next((i for i, s in enumerate(st) if s in ("now", "fail", "warn")), len(st) - 1 if st[-1] == "done" else 0)
    return {"steps": steps, "msg": msg, "state": state, "at": at, "who": who,
            "help": pair_help(z, p, open_now and not p.get("knock") and now - p["start"] >= 45 or st[2] == "fail") if waiting else None,
            # what is wrong, or what it waits for (the step itself says when it is checking or done)
            "status": c["status"] if c and (state in ("down", "degraded") or st[-1] == "todo") else "",
            "status_label": c["status_label"] if c and state in ("down", "degraded") else ""}


def pair_help(z, p, open_it: bool) -> dict:
    """What happens before a device shows, and what to try when nothing shows up."""
    ch = (z.stick or {}).get("channel")
    via = z.devices.get((p or {}).get("via") or "") or {}
    knock = bool(p and p.get("knock"))
    items = [
        "The stick says nothing until the device has joined. Before that, the device searches for the network channel by "
        "channel, which often takes 10 to 30 seconds after the reset. Then each step shows here at once.",
        "Is it in pairing mode? On most temperature sensors: hold the button for about 5 seconds until the light blinks. "
        "Its manual says exactly how.",
        "Was it paired with another hub or network before? Reset it first, or it keeps looking for the old one.",
        "Hold it within a metre or two of the stick, choose only through the stick, and press Add a Zigbee device again." if not
        via.get("coordinator") else "Hold it within a metre or two of the stick and press Add a Zigbee device again.",
        "Put in a fresh battery: a weak coin cell often gives up halfway.",
    ]
    if ch == 26:
        items.append("Your Zigbee network uses channel 26, which some devices cannot use. If no device of that kind joins, "
                     "move Zigbee to channel 15, 20 or 25.")
    return {"title": "Nothing shows up?", "open": open_it, "items": items,
            "heard": "The stick has heard something during this pairing: see What ZHA did below." if knock else
                     "The stick has not heard any new device during this pairing." if p else ""}


def device_rows(z) -> tuple[list[dict], int]:
    rows, bad = [], 0
    now = time.time()
    change = z.last_change()
    lost = {d["ieee"] for d in z.lost_since_change()}
    kids: dict[str, list[str]] = {}  # router → the end devices directly under it, as its own neighbour table says
    for x in z.devices.values():  # (only end devices take a child place; some plugs also list routers as children)
        if x.get("parent") and x.get("type") == "EndDevice":
            kids.setdefault(x["parent"], []).append(x["name"])
    for d in list(z.devices.values()):
        if d["coordinator"]:
            continue
        batt_dev = "Mains" not in d["power"] if d["power"] else False
        if z.gone(d):
            days = round((now - d["seen"]) / 86400) if d["seen"] else None
            rows.append({"label": d["name"], "state": "", "key": f"dev-{d['ieee']}", "detail": _raw(d),
                         "actions": [rm_action(z, d["ieee"])],
                         "cells": {**info_cells(d), "status": {"text": STATUS_WORD[""], "dot": "", "tip": "probably no longer in use"},
                                   "type": ROLE.get(d["type"], "device"), "battery": "", "signal": "",
                                   "heard": {"text": f"not heard for {days} days" if days else "never heard", "state": "down"},
                                   "via": ""},
                         "value": " · ".join([f"not heard for {days} days" if days else "never heard",
                                              "probably no longer in use", ROLE.get(d["type"], "device")]),
                         "_o": (3, name_key(d["name"]))})
            continue
        problems, state = [], "up"
        if d["ieee"] in lost:
            problems.append("not heard since the new stick" if change["kind"] == "stick" else "not heard since the channel change")
            state = "degraded"
        if not d["available"]:
            problems.append("not responding")
            state = "down"
        b = z.battery(d["ieee"]) if batt_dev else None
        if b is not None and b < 20:
            problems.append(f"battery {b} %")
            state = "down" if b < 10 else (state if state == "down" else "degraded")
        sig = signal_state(d)
        if sig in ("down", "degraded") and d["available"]:
            problems.append("weak signal")
            state = state if state == "down" else "degraded"
        if d["ieee"] in z.noconf:
            problems.append("joined again, but its reporting is not set up: press its button, then Check configuration")
            state = state if state == "down" else "degraded"
        still = z.still_what(d["ieee"]) if d["available"] else None
        blank = z.blank(d["ieee"]) if d["available"] else None
        if blank:
            problems.append(f"no real readings since {_t(blank)}")
            state = "down"
        elif still:
            what, ts, _, alive = still
            problems += [f"{what} stopped changing {_t(ts)}"] if alive else [f"no new values since {_t(ts)}"]
            state = "down" if alive else state if state == "down" else "degraded"
        quiet_h = 25 if batt_dev else 3
        if d["available"] and d["seen"] and now - d["seen"] > quiet_h * 3600:
            problems.append("quiet for a long time")
            state = state if state == "down" else "degraded"
        if state != "up":
            bad += 1
        parts = problems + [ROLE.get(d["type"], d["type"].lower() or "device"), f"heard {_t(d['seen'])}"]
        notes = []  # what the table shows under the status: a countdown, the last check
        if signal_text(d):
            parts.append(signal_text(d))
        if b is not None and not (b < 20):
            parts.append(f"battery {b} %")
        via = via_text(z, d)
        if via:
            parts.append(via)
        left = unavailable_in(z, d, batt_dev, now)
        if left is not None:
            parts.append(f"ZHA marks it unavailable in {left} min unless it is heard")
            notes.append(parts[-1])
        r = z.reconf if z.reconf and z.reconf["ieee"] == d["ieee"] and now - z.reconf["start"] < 1800 else None
        c = reconf_row(r, batt_dev) if r and not r.get("lost") else None
        if c and not (c["state"] == "degraded" and d["seen"] and d["seen"] > r["start"] + 60):
            # what the last Check configuration found; one without answer is old news once the device is heard again
            if r["running"] and not r.get("failed"):
                chk = ["checking its configuration… if it runs on battery, press its button now"]
            elif c["state"] == "degraded":
                chk = ["Check configuration got no answer: ZHA kept the device as it was, nothing was lost",
                       "press its button, then Check again within a few seconds" if batt_dev else
                       "check that it has power and is within reach, then Check again"]
                if state == "up":
                    state, bad = "degraded", bad + 1
            else:
                chk = ["configuration checked"] + c["value"].split(" · ")
            parts += chk
            notes += chk
        par = z.devices.get(d.get("parent") or "")
        # the status column is a coloured dot and a word; the whole story shows on hover and in the details
        cells = {**info_cells(d), "status": {"text": STATUS_WORD[state], "dot": state, "state": state,
                                             "tip": " · ".join(problems + notes) or ("the check got no answer" if state != "up" else "works")},
                 "type": ROLE.get(d["type"], d["type"].lower() or "device"),
                 "battery": {"text": f"{b} %", "state": "down" if b < 10 else "degraded" if b < 20 else ""} if b is not None
                            else "mains power" if not batt_dev and d["power"] else "",
                 "signal": {"text": "none", "state": "down", "tip": "not responding, so no signal"} if not d["available"] else
                           {"text": SIGNAL_WORD.get(sig, ""), "state": sig if sig != "up" else "", "tip": signal_text(d)} if sig else "",
                 "heard": {"text": _t(d["seen"]), "state": "degraded" if "quiet for a long time" in problems else ""},
                 "via": ("the stick" if par["coordinator"] else par["name"]) if par else "",
                 "children": children_cell(kids, d)}
        rows.append({"label": d["name"], "value": " · ".join(parts), "state": state, "key": f"dev-{d['ieee']}", "cells": cells,
                     "sort": {"status": {"down": 0, "degraded": 1}.get(state, 2), "heard": d["seen"] or None, "signal": d.get("lqi"),
                              "battery": b},
                     "detail": _raw(d), "actions": [{"id": "reconfigure", "label": "Check configuration", "value": d["ieee"], "icon": "check"},
                                                    rm_action(z, d["ieee"])],
                     "_o": ({"down": 0, "degraded": 1}.get(state, 2), name_key(d["name"]))})
    rows.sort(key=lambda r: r.pop("_o"))
    return rows, bad


LEVEL_STATE = {"error": "down", "warning": "degraded", "down": "down", "info": "up", "unknown": ""}
LEVEL_WORD = {"error": "error", "warning": "warning", "down": "stopped", "info": "info", "unknown": "unknown level"}


def log_rows(z) -> tuple[list[dict], int, int]:
    rows, warn, err = [], 0, 0
    day = time.time() - 86400
    for key, g in reversed(list(z.log.items())[-80:]):
        if g["last"] >= day:
            warn += g["level"] == "warning"
            err += g["level"] in ("error", "down")
        parts = [g["text"], _t(g["last"], True)]
        if g["count"] > 1:
            mins = max(1, round((g["last"] - g["first"]) / 60))
            parts.append(f"{g['count']} times in {mins} min")
        parts.append(LEVEL_WORD.get(g["level"], "unknown level"))
        rows.append({"label": g["who"], "value": " · ".join(parts), "state": LEVEL_STATE.get(g["level"], ""),
                     "key": f"log-{key}", "detail": g["raw"] or None, "time": _t(g["last"], True),
                     "text": " · ".join([g["text"]] + parts[2:])})
    return rows, warn, err


def _count(n: int, one: str, many: str) -> str:
    return one if n == 1 else many.format(n)


def zha_panels(z) -> list[dict]:
    """Two boxes: the Zigbee tools under Network, Zigbee (pairing and the log), and the device list under Devices."""
    rows, bad = device_rows(z)
    devs = " · ".join([_count(len(rows), "1 device", "{} devices")] +
                      ([_count(bad, "1 needs attention", "{} need attention")] if bad else []))
    if z.state != "ready":
        text = {"connecting": "Connecting to Home Assistant…"}.get(z.state, z.error or "ZHA is not available")
        row = [{"label": "ZHA", "value": text, "state": "" if z.state == "connecting" else "down"}]
        return ([status_panel(rows, bad, text)] if z.state != "connecting" else []) + [
                {"id": "zigbee", "place": "network/zigbee", "place_label": "Zigbee", "title": "Zigbee (ZHA)", "rows": row},
                {"id": "zigbee-devices", "place": "devices/zigbee", "place_label": "Zigbee", "title": "Zigbee devices", "rows": row}]
    p = z.pair
    open_now = bool(p and p.get("open"))
    joins = pair_summary_rows(z) + [r for j in reversed(list(z.joins.values())) for r in join_rows(z, j)]
    acts = [{"id": "stop_pair", "label": "Stop", "style": "danger"}] if open_now else \
        [{"id": "pair", "label": "Add a Zigbee device", "style": "primary", "options": pair_options(z)}]
    # newest first, in the order they joined (a line does not jump when its device answers)
    cards = [join_card(z, j) for j in sorted(z.joins.values(), key=lambda j: -min(j["steps"].values() or [time.time()]))]
    flow = pair_flow(z, cards)
    heard = [r for r in pair_summary_rows(z) if not r["key"].startswith("pair-none")]
    # NetMaster before 0.2.25 draws the rows as a list; later ones draw the steps and the cards (web.js)
    adding = {"id": "adding", "title": "Adding a device", "open": True, "view": "pairing", "rows": joins,
              "flow": flow, "cards": cards, "heard": heard,
              "badge": f"step {flow['at'] + 1} of {len(FLOW)} · {FLOW[flow['at']]}" if flow["state"] in ("", "down", "degraded")
              else _count(len(cards), "1 device", "{} devices"),
              "actions": [{"id": "clear_pair", "label": "Clear the list", "icon": "close"}] if z.joins else []}
    note = "If a device will not join, choose only through the stick and hold it close to the stick." if not open_now else ""
    lrows, warn, err = log_rows(z)
    log = {"id": "log", "title": "Zigbee log", "filter": True, "open": False, "rows": lrows, "view": "timeline", "timeline": True,
           "badge": " · ".join(x for x in [_count(err, "1 error", "{} errors") if err else "",
                                           _count(warn, "1 warning", "{} warnings") if warn else ""] if x)
           or "nothing in the last 24 hours",
           "note": "ZHA's warnings and errors in plain words, newest first. Click a line for ZHA's original text."}
    since = time.time() - 1800
    lv = live_rows(z, since)
    active = open_now or bool(z.watch)
    live = {"id": "live", "title": "What ZHA did", "open": active, "filter": True, "view": "timeline", "timeline": True, "rows": lv or
            [{"label": "ZHA", "value": "nothing yet: the lines show here while a device is added, checked or pinged",
              "state": ""}],
            "badge": ("watching" + (" · " if lv else "")) if active else "" + (_count(len(lv), "1 line", "{} lines") if lv else ""),
            "note": "ZHA's detailed log in plain words, newest first, while a device is added, checked or pinged. "
                    "Click a line for ZHA's original text.",
            "actions": [{"id": "clear_live", "label": "Clear"}] if lv else []}
    if active and lv:
        live["badge"] = "watching · " + _count(len(lv), "1 line", "{} lines")
    tools = {"id": "zigbee", "place": "network/zigbee", "place_label": "Zigbee", "title": "Zigbee (ZHA)",
             "subtitle": " · ".join(x for x in ["open for new devices" if open_now else "", devs] if x),
             "link": {"tab": "devices", "label": "Show Zigbee devices", "panel": "zigbee-devices"},
             "actions": acts, "note": note, "sections": [adding, live, log],
             "countdown": {"seconds": max(0, round(p["until"] - time.time())), "label": "Closes in"} if open_now else None}
    # the list starts folded: the summary says what is wrong, open it to see every device
    n_down = sum(r["state"] == "down" for r in rows)
    n_deg = sum(r["state"] == "degraded" for r in rows)
    n_gone = sum(r["state"] == "" for r in rows)
    summary = " · ".join([_count(len(rows), "1 device", "{} devices")] +
                         ([_count(n_down, "1 with a problem", "{} with a problem")] if n_down else []) +
                         ([_count(n_deg, "1 to keep an eye on", "{} to keep an eye on")] if n_deg else []) +
                         ([_count(n_gone, "1 probably no longer in use", "{} probably no longer in use")] if n_gone else []) +
                         ([] if n_down or n_deg else ["all work"]))
    gone_now = [{"label": r["name"], "value": f"removed from ZHA by NetMaster · {_t(r['ts'], True)}", "state": "",
                 "key": f"removed-{i}"} for i, r in z.removed.items() if time.time() - r["ts"] < 600]
    devices = {"id": "zigbee-devices", "place": "devices/zigbee", "place_label": "Zigbee", "title": "Zigbee devices", "subtitle": devs,
               "rows": gone_now, "link": {"tab": "tools", "label": "Add a Zigbee device", "panel": "zigbee"},
               "sections": [{"id": "all", "title": "All Zigbee devices", "open": True, "filter": True,
                             "badge": summary, "rows": rows, "view": "devices", "columns": DEVICE_COLUMNS, "name_label": "Device",
                             "note": "Problems first, then alphabetical. Check configuration asks the device again; "
                                     "Remove takes it out of ZHA and Home Assistant."}],
               "progress": check_progress(z)}
    return [status_panel(rows, bad), tools, devices]


def check_progress(z) -> dict | None:
    """The device check going on, as a progress bar with its step."""
    r = z.reconf
    if not r or not r.get("running") or r.get("failed"):
        return None
    name = (z.devices.get(r["ieee"]) or {}).get("name") or r["ieee"]
    answered = bool(r["binds"] or r["reports"])
    return {"label": f"{name}: binding and setting up reporting" if answered else f"{name}: waiting for the device to answer",
            "step": 2 if answered else 1, "of": 2, "started": r["start"], "seconds": 0}


def status_panel(rows, bad, problem: str = "") -> dict:
    """A small box on the Overview: only the Zigbee devices with a problem."""
    if problem:
        show = [{"label": "ZHA", "value": problem, "state": "down"}]
    elif bad:
        show = [{k: r[k] for k in ("label", "value", "state")} for r in rows if r["state"] in ("down", "degraded")]
    else:
        show = [{"label": "Zigbee", "value": _count(len(rows), "the device works", "all {} devices work"), "state": "up"}]
    return {"id": "zigbee-status", "tab": "overview", "title": "Zigbee devices",
            "subtitle": _count(bad, "1 needs attention", "{} need attention") if bad else "",
            "link": {"tab": "devices", "label": "Show all", "panel": "zigbee-devices"}, "rows": show}


# ---------- the Zigbee stick ----------
# Silicon Labs counter names (bellows), in plain words; True: a rise is a problem.
COUNTERS = {
    "MAC_TX_UNICAST_FAILED": ("Sends that failed after every retry", True),
    "APS_DATA_TX_UNICAST_FAILED": ("Messages that never reached the device", True),
    "MAC_TX_UNICAST_RETRY": ("Sends that needed a retry", False),
    "PHY_CCA_FAIL_COUNT": ("Times the channel was too busy to send (interference)", True),
    "NEIGHBOR_STALE": ("Neighbours that went quiet", True),
    "NEIGHBOR_REMOVED": ("Neighbours removed", False),
    "NEIGHBOR_ADDED": ("Neighbours added", False),
    "CHILD_REMOVED": ("Devices that stopped using the stick as parent", False),
    "JOIN_INDICATION": ("Devices that joined or rejoined", False),
    "ROUTE_DISCOVERY_INITIATED": ("Route searches", False),
    "ADDRESS_CONFLICT_SENT": ("Address conflicts", True),
    "ASH_FRAMING_ERROR": ("Errors on the USB link to the stick", True),
    "ASH_OVERFLOW_ERROR": ("Errors on the USB link to the stick", True),
    "ASH_OVERRUN_ERROR": ("Errors on the USB link to the stick", True),
    "NWK_DECRYPTION_FAILURE": ("Messages that could not be decrypted", True),
    "APS_DECRYPTION_FAILURE": ("Messages that could not be decrypted", True),
    "NWK_FRAME_COUNTER_FAILURE": ("Messages rejected as repeats (frame counter)", True),
    "APS_FRAME_COUNTER_FAILURE": ("Messages rejected as repeats (frame counter)", True),
    "ALLOCATE_PACKET_BUFFER_FAILURE": ("Times the stick ran out of packet memory", True),
    "PHY_TO_MAC_QUEUE_LIMIT_REACHED": ("Times the stick's send queue was full", True),
    "BROADCAST_TABLE_FULL": ("Times the broadcast table was full", True),
}


def parse_counters(o) -> dict:
    """{group: {NAME: value}} from zigpy's counters in ZHA's diagnostics (a counter may be a number or an object)."""
    out = {}
    for group, cs in (o or {}).items() if isinstance(o, dict) else []:
        if not isinstance(cs, dict):
            continue
        g = {}
        for name, v in cs.items():
            if isinstance(v, dict):
                v = v.get("value", (v.get("_raw_value") or 0) + (v.get("_last_reset_value") or 0))
            if isinstance(v, (int, float)):
                g[str(name).split(".")[-1].upper().removeprefix("COUNTER_")] = int(v)
        if g:
            out[str(group)] = g
    return out


def ping_options(z) -> list[dict]:
    """Routers and plugs first: they are awake. Battery devices sleep and seldom answer."""
    devs = [d for d in z.devices.values() if not d["coordinator"] and not z.gone(d) and d["ep"]]
    awake = sorted((d for d in devs if "Mains" in (d["power"] or "")), key=lambda d: name_key(d["name"]))
    sleepy = sorted((d for d in devs if "Mains" not in (d["power"] or "")), key=lambda d: name_key(d["name"]))
    return [{"value": d["ieee"], "label": d["name"]} for d in awake] + \
        [{"value": d["ieee"], "label": f"{d['name']} (battery, may sleep)"} for d in sleepy]


def via_text(z, d) -> str:
    par = z.devices.get(d.get("parent") or "")
    if not par:
        return ""
    return "directly on the stick" if par["coordinator"] else f"via {par['name']}"


def unavailable_in(z, d, batt_dev: bool, now: float) -> int | None:
    """Minutes until ZHA marks an unheard device unavailable, when that is near (the last quarter, at most an hour)."""
    if not d["available"] or not d["seen"]:
        return None
    limit = z.unavail["battery" if batt_dev else "mains"]
    left = limit - (now - d["seen"])
    return max(1, round(left / 60)) if 0 < left <= min(3600, limit / 4) else None


def _radio(r: str) -> str:
    return _zhalink().RADIO.get(r, r or "unknown radio")


def change_text(c) -> str:
    if c["kind"] == "stick":
        return f"new stick: {_radio(c['old'])} → {_radio(c['new'])}, channel {c['ch_new']}"
    return f"channel {c['old']} → {c['new']}"


def counter_rows(zb) -> tuple[list[dict], str]:
    cur = zb.get("counters") or {}
    if not cur:
        return [], ""
    prev = (zb.get("prev") or {}).get("counters") or {}
    since = _t((zb.get("prev") or {}).get("ts")) if prev else ""
    rows, seen, raw = [], set(), []
    for group, cs in cur.items():
        for name, v in sorted(cs.items()):
            raw.append(f"{group}.{name}: {v}")
            text, bad = COUNTERS.get(name, (None, False))
            if not text or text in seen:
                continue
            seen.add(text)
            same = [n for n, (t, _) in COUNTERS.items() if t == text]
            total = sum(cs.get(n, 0) for n in same)
            old = sum(prev.get(group, {}).get(n, 0) for n in same) if prev else None
            delta = total - old if old is not None and total >= old else None
            parts = ([f"{delta} since {since}"] if delta is not None else []) + [f"{total} since the stick started"]
            state = ("degraded" if bad and (delta if delta is not None else total) > 0 else "up") if bad else ""
            rows.append({"label": text, "value": " · ".join(parts), "state": state, "key": f"cnt-{name}"})
    ok, fail = 0, 0
    for cs in cur.values():
        ok, fail = ok + cs.get("MAC_TX_UNICAST_SUCCESS", 0), fail + cs.get("MAC_TX_UNICAST_FAILED", 0)
    if ok + fail:
        pct = round(100 * fail / (ok + fail), 1)
        rows.insert(0, {"label": "Failed sends", "value": f"{pct} % of {ok + fail}", "key": "cnt-share",
                        "state": "down" if pct >= 5 else "degraded" if pct >= 1 else "up"})
    ok, fail = (sum(cs.get(n, 0) for cs in cur.values()) for n in ("APS_DATA_TX_UNICAST_SUCCESS", "APS_DATA_TX_UNICAST_FAILED"))
    if ok + fail >= 50:
        pct = round(100 * fail / (ok + fail), 1)  # also counts devices that are switched off or gone
        rows.insert(1, {"label": "Messages without an answer", "value": f"{pct} % of {ok + fail}", "key": "cnt-aps",
                        "state": "degraded" if pct >= 10 else "up"})
    rows[-1:] and rows.append({"label": "Raw values", "value": f"{len(raw)} values", "state": "", "key": "cnt-raw",
                               "detail": "\n".join(raw)})
    return rows, f"read {_t(zb.get('ts'))}"


RM_WAIT = 20  # seconds to press Confirm removal


def rm_action(z, what: str) -> dict:
    p = z.rm_pending
    if p and p["what"] == what and time.time() - p["t"] <= RM_WAIT:
        return {"id": "remove", "label": "Confirm removal", "value": what, "style": "danger", "icon": "remove"}
    return {"id": "remove", "label": "Remove all" if what == "gone" else "Remove", "value": what, "icon": "remove"}


def pair_options(z) -> list[dict]:
    """Where new devices may join: anywhere, only on the stick, or only through one router (when a device will not join,
    pairing it close to one chosen device often works)."""
    coord = next((d for d in z.devices.values() if d["coordinator"]), None)
    opts = [{"value": "", "label": "through any router"}]
    if coord:
        opts.append({"value": coord["ieee"], "label": "only through the stick"})
    routers = [d for d in z.devices.values() if d["type"] == "Router" and d["available"] and not z.gone(d)]
    opts += [{"value": d["ieee"], "label": f"only through {d['name']}"} for d in sorted(routers, key=lambda d: name_key(d["name"]))]
    return opts


LIVE_STATE = {"warning": "degraded", "error": "down", "critical": "down"}


def live_rows(z, since: float) -> list[dict]:
    """What ZHA did while NetMaster was watching closely, newest first."""
    rows = []
    for i, e in enumerate(reversed([e for e in z.live if e["ts"] >= since][-40:])):
        d, j = z.devices.get(e["ieee"]) or {}, z.joins.get(e["ieee"]) or {}
        who = d.get("name") or j.get("name") or (f"{j.get('manuf') or ''} {j.get('model') or ''}".strip()) or e["who"]
        rows.append({"label": who, "value": f"{e['text']} · {_t(e['ts'], True)}", "state": LIVE_STATE.get(e["level"], ""),
                     "key": f"live-{e['ts']}-{i}", "detail": e["raw"], "time": _t(e["ts"], True), "text": e["text"]})
    return rows


def pair_summary_rows(z) -> list[dict]:
    """While open: has anything new reached ZHA? After: what the pairing found, also when nothing came."""
    p, now = z.pair, time.time()
    if not p:
        return []
    rows = []
    for h in p.get("heard") or []:
        who = h["name"] or h["nwk"] or h["ieee"] or "a device"
        text = {"unknown": "a device ZHA does not know is sending: often one that was removed but never heard it. "
                           "Reset it (see its manual) and it can join again",
                "noopen": "could not be opened for new devices: it did not answer. Choose another router or the stick",
                "denied": "tried to join, but the stick did not let it in: it tried through a router that was not open. "
                          "Choose through any router, or hold it close to the router you chose",
                "left": "left the network"}.get(h["kind"], h["kind"])
        rows.append({"label": who, "value": text, "state": "degraded", "key": f"heard-{h['kind']}-{h['ieee']}{h['nwk']}"})
    if p.get("joined"):
        return rows
    via = z.devices.get(p.get("via") or "") or {}
    where = ("the stick" if via.get("coordinator") else via.get("name")) if via else ""
    if p.get("open") and now - p["start"] >= 45:
        rows.insert(0, {"label": "So far", "key": "pair-none", "state": "",
                        "value": "nothing new has reached ZHA yet · " +
                                 ("check that the device is in pairing mode: often its light blinks" if not rows else
                                  "see the lines below")})
    elif not p.get("open") and p.get("ended") in ("time", "stopped") and now - p["start"] >= 45:
        rows.insert(0, {"label": "Last pairing", "key": "pair-none", "state": "down",
                        "value": f"no new device reached ZHA · {_t(p['start'], True)}"})
        rows.insert(1, {"label": "Likely cause", "key": "pair-none-why", "sub": True, "state": "",
                        "value": "the device was not in pairing mode, or it was too far from " +
                                 (f"{where}" if where else "the stick and the routers") +
                                 " · a weak battery can also stop it halfway"})
        rows.insert(2, {"label": "Next step", "key": "pair-none-next", "sub": True, "state": "",
                        "value": "reset it again (see its manual, often hold the button until the light blinks), "
                                 "keep it within a metre or two of the stick, choose only through the stick and press "
                                 "Add a Zigbee device · a fresh battery helps if it still does not join"})
    return rows


def stick_panel(z, zb, busy) -> dict:
    """The stick: first how it is and what needs a look, then one folded part per question. A row marked "sub" belongs
    to the row before it, which opens to show it; a row marked "tool" is something to press, with what it does."""
    st, now, todo = z.stick, time.time(), []
    devs = [d for d in z.devices.values() if not d["coordinator"] and not z.gone(d)]
    routers = [d for d in devs if d["type"] == "Router" and d["available"]]
    heard_6h = sum(1 for d in devs if d["seen"] and now - d["seen"] < 6 * 3600)
    silent = now - z.heard_ts if z.heard_ts else None
    quiet, hung = silent is None or silent >= 900, bool(z.hang["told"])
    last = f"last message {_ago(silent)} ago" if silent is not None else "no message yet"

    # what needs a look, each with what it means and what to do
    if st.get("error"):
        todo.append({"label": "The stick's settings cannot be read", "value": st["error"], "state": "degraded", "key": "todo-read"})
    if hung:
        todo.append({"label": "The stick does not answer", "value": z.hang["result"] or last, "state": "down", "key": "todo-hang"})
    elif quiet:
        todo.append({"label": "No messages from the devices", "value": last, "state": "degraded", "key": "todo-quiet"})
    events = [e for e in z.stick_ev if now - e["ts"] < 7 * 86400]
    today = sum(1 for e in events if now - e["ts"] < 86400)
    if today:
        todo.append({"label": "The contact with the stick was lost", "state": "down" if today >= 3 else "degraded", "key": "todo-contact",
                     "value": _count(today, "1 time in the last day", "{} times in the last day")})
        todo.append({"label": "What to do", "sub": True, "key": "todo-contact-next", "state": "",
                     "value": "Check that the stick sits firmly, on a USB extension cable and away from USB 3 ports and disks."})
    for text, n in z.counters.faults(now).items():
        todo.append({"label": "The stick counts errors", "key": f"fault-{text}", "state": "degraded", "value": f"{text} · {n} in the last day"})
    c = z.last_change()
    lost = sorted(z.lost_since_change(), key=lambda d: name_key(d["name"]))
    since = ("Since the new stick" if c["kind"] == "stick" else "Since the channel change") if c else ""
    if lost:
        todo.append({"label": _count(len(lost), "1 device did not follow", "{} devices did not follow"), "state": "degraded", "key": "lost",
                     "value": "when the stick was changed" if c["kind"] == "stick" else "when the channel was changed"})
        for d in lost:
            left = unavailable_in(z, d, "Mains" not in (d["power"] or ""), now)
            todo.append({"label": d["name"], "sub": True, "state": "down" if not d["available"] else "degraded",
                         "key": f"lost-{d['ieee']}",
                         "value": " · ".join(x for x in [f"last heard {_t(d['seen'])}", f"{d['manuf']} {d['model']}",
                                                         "unavailable" if not d["available"] else
                                                         (f"ZHA marks it unavailable in {left} min" if left else "")] if x)})
        todo.append({"label": "What to do", "sub": True, "key": "lost-next", "state": "",
                     "value": "Devices that slept through the change may still be on the old network. Wake each by "
                              "pressing its button. If it is not heard within a minute, pair it again with Add a "
                              "Zigbee device, without removing it first: it keeps its name and history."})
    fw = st.get("fw") or "unknown"
    if st.get("radio") == "ezsp" and fw[:1].isdigit() and int(fw.split(".")[0]) < 7:
        todo.append({"label": "Old firmware", "state": "degraded", "key": "stick-fw",
                     "value": "version 7 and later fix many stability problems on Silicon Labs sticks"})
    bad = sum(1 for r in todo if not r.get("sub"))
    head = {"head": True, "key": "stick-head", "state": "down" if hung else "degraded" if bad else "up",
            "label": "The stick does not answer" if hung else "The stick works" if not quiet and not st.get("error")
            else "Not sure that the stick works",
            "value": " · ".join(x for x in [last, f"channel {st['channel']}" if st.get("channel") else "",
                                            _count(len(devs), "1 device", "{} devices"),
                                            _count(bad, "1 thing to look at", "{} things to look at") if bad else "nothing to do"] if x)}
    sections = [{"id": "stick-now", "title": "Status", "open": True, "view": "stick", "rows": [head] + todo}]

    def part(sid, title, badge, note, rows, state="", **more):
        sections.append({"id": sid, "title": title, "badge": badge, "note": note, "open": False, "view": "stick",
                         "state": state, "rows": rows} | more)

    # contact
    rows = [{"label": "Last message", "key": "stick-alive", "state": "down" if hung else "degraded" if quiet else "up",
             "value": f"{_ago(silent)} ago" if silent is not None else "no message yet"},
            {"label": "Heard in the last 6 hours", "key": "stick-heard", "state": "", "value": f"{heard_6h} of {len(devs)} devices"},
            {"label": "Lost contact", "key": "stick-contact", "state": "down" if today >= 3 else "degraded" if today else "up",
             "value": _count(len(events), "1 time in the last 7 days", "{} times in the last 7 days") if events
             else "not in the last 7 days"}]
    for e in reversed(events[-10:]):
        rows.append({"label": _t(e["ts"]), "sub": True, "state": "", "key": f"ev-{e['ts']}", "value": e["text"]})
    rows.append({"label": "Ping a device", "tool": True, "key": "tool-ping", "state": "",
                 "value": "Sends a short message to one device and shows how fast it answers. Battery devices often sleep and do not answer.",
                 "actions": [{"id": "ping", "label": "Ping", "options": ping_options(z)}]})
    for r in reversed(list(z.pings.values())):
        rows.append({"label": r["name"], "key": f"ping-{r['ieee']}", "state": "" if r["running"] else "up" if r["ok"] else "down",
                     "value": "waiting for an answer…" if r["running"] else f"answered in {r['ms']} ms" if r["ok"] else r["why"]})
    part("stick-link", "Contact", last, "Does the stick answer, and has the contact been lost?", rows,
         "down" if hung or today >= 3 else "degraded" if quiet or today else "up")

    # network
    direct = [d for d in devs if (z.devices.get(d.get("parent") or "") or {}).get("coordinator")]
    via = sum(1 for d in devs if d.get("parent") and d not in direct)
    rows = [{"label": "Channel", "key": "net-ch", "state": "", "value": str(st.get("channel") or "unknown")},
            {"label": "Routers working", "key": "net-routers", "state": "", "value": str(len(routers))},
            {"label": "Directly on the stick", "key": "net-direct", "state": "", "value": _count(len(direct), "1 device", "{} devices")},
            {"label": "Via routers", "key": "net-via", "state": "", "value": _count(via, "1 device", "{} devices")}]
    if c:
        rows.append({"label": since, "key": "net-since", "state": "degraded" if lost else "up",
                     "value": _count(len(lost), "1 device not heard", "{} devices not heard") if lost else "every device has been heard"})
        rows.append({"label": "Changes", "key": "net-changes", "state": "",
                     "value": _count(len(z.changes[-5:]), "1 change of stick or channel", "{} changes of stick or channel")})
        for x in reversed(z.changes[-5:]):
            rows.append({"label": _t(x["ts"]) if _zhalink().exact(x) else "between {} and {}".format(
                             *(time.strftime("%Y-%m-%d %H:%M", time.localtime(x[k])) for k in ("from", "ts"))),
                         "sub": True, "key": f"chg-{x['key']}", "state": "", "value": change_text(x)})
    u = z.unavail
    rows.append({"label": "When a device counts as unavailable", "key": "rule", "state": "", "value": "ZHA's rule"})
    rows += [{"label": "Battery device", "sub": True, "key": "rule-b", "state": "",
              "value": f"after {round(u['battery'] / 3600)} h without a message"},
             {"label": "Mains device", "sub": True, "key": "rule-m", "state": "",
              "value": f"after {round(u['mains'] / 3600)} h without a message"},
             {"label": "Good to know", "sub": True, "key": "rule-n", "state": "",
              "value": "Buttons that are seldom pressed often look unavailable for that reason alone."}]
    rows.append({"label": "Scan neighbours", "tool": True, "key": "tool-scan", "state": "",
                 "value": "Asks every router which devices it has, so the map and the numbers above are right. Takes a few minutes.",
                 "actions": [{"id": "neighbours", "label": "Scan neighbours"}]})
    part("stick-net", "Network", " · ".join([f"channel {st['channel']}"] * bool(st.get("channel"))
                                            + [_count(len(routers), "1 router working", "{} routers working")]),
         "Which channel is used, how the devices are connected and what has changed.", rows)

    # radio
    zb = zb or {}
    ez = (zb.get("counters") or {}).get("ezsp_counters") or {}
    if z.counters.ts > (zb.get("ts") or 0) and z.counters.now and (ez or len(z.counters.now) > 20):  # heard since the last scan
        zb = {**zb, "ts": z.counters.ts, "counters": {**(zb.get("counters") or {}), "ezsp_counters": {
            **ez, **{k: v for k, v in z.counters.now.items() if not ez or k in ez}}}}
    crow, cbadge = counter_rows(zb)
    main = [r for r in crow if r["key"] in ("cnt-share", "cnt-aps")]
    # numbers since the start say little by themselves: only errors on the USB link are marked
    rest = [r | {"sub": True, "state": r["state"] if r["key"].startswith("cnt-ASH") else ""} for r in crow if r not in main]
    worst = next((x for x in ("down", "degraded") if any(r["state"] == x for r in main)), "up" if main else "")
    rows = list(main)
    if rest:
        rows += [{"label": "All counters", "key": "cnt-all", "state": "", "value": cbadge}] + rest
    if z.counters_off():
        rows.append({"label": "Live error counters", "tool": True, "key": "stick-live", "state": "",
                     "value": "Tells you at once when the stick counts errors. ZHA restarts once, which takes about a minute.",
                     "actions": [{"id": "follow_counters", "label": "Turn on"}]})
    rows.append({"label": "Read counters", "tool": True, "key": "tool-count", "state": "",
                 "value": "Reads the numbers now instead of with the daily scan. It also measures channel noise, which keeps the radio "
                          "busy for about 4 seconds.",
                 "actions": [{"id": "counters", "label": "Read counters"}]})
    part("counters", "Radio quality", f"failed sends {main[0]['value'].split(' % ')[0]} %" if main and main[0]["key"] == "cnt-share"
         else cbadge or "not read yet", "How well messages get through, counted by the stick since it last started.", rows, worst)

    # the stick itself
    rows = [{"label": lb, "key": f"about-{lb}", "state": "", "value": str(v)} for lb, v in [
        ("Type", _radio(st.get("radio")) if st.get("radio") else ""), ("Firmware", fw), ("Connected at", st.get("path")),
        ("Speed", f"{st['baud']} baud" if st.get("baud") else ""), ("Address (IEEE)", st.get("ieee")),
        ("Network ID (PAN)", st.get("pan")), ("Radio library", st.get("lib"))] if v not in (None, "")]
    part("stick-about", "About the stick", f"firmware {fw}", "Model, firmware and how it is connected.", rows)

    gone = [d for d in z.devices.values() if not d["coordinator"] and z.gone(d)]
    if gone:
        part("gone", "Old devices", _count(len(gone), "1 device", "{} devices"),
             f"Not heard for over {_zhalink().GONE_DAYS} days. Remove the ones that are gone: they are "
             "removed from ZHA and Home Assistant, with their entities. One you still use can be paired again.",
             [{"label": d["name"], "state": "", "key": f"gone-{d['ieee']}",
               "value": f"last heard {_t(d['seen'])} · {d['manuf']} {d['model']}", "actions": [rm_action(z, d["ieee"])]}
              for d in sorted(gone, key=lambda d: name_key(d["name"]))], filter=True, actions=[rm_action(z, "gone")])
    progress = None
    running = [r for r in z.pings.values() if r["running"]]
    if running:
        progress = {"label": f"Pinging {running[-1]['name']}", "started": running[-1]["start"], "seconds": 0}
    elif busy:
        progress = busy
    elif z.topo:
        progress = {"label": "Scanning neighbours: ZHA asks each router which devices it has", "started": z.topo["start"],
                    "seconds": 240}
    elif z.hang["checking"]:
        progress = {"label": "Testing the stick: pinging routers", "started": z.hang.get("started") or now, "seconds": 0}
    return {"id": "zigbee-stick", "place": "network/zigbee", "place_label": "Zigbee", "title": "Zigbee stick", "sections": sections, "progress": progress}


ZB_HIST = 30        # Zigbee noise scans kept
ZB_MIN_SCANS = 5    # scans needed before another Zigbee channel is suggested
ZB_MIN_DAYS = 3     # and over at least this many days


def zb_typical(hist: list[dict]) -> tuple[dict, dict]:
    """The median noise per channel over the scans, leaving out each scan's own channel. ({ch: %}, {ch: scans})"""
    per: dict[int, list] = {}
    for h in hist:
        for c, v in (h.get("energy") or {}).items():
            c = int(c)
            if c != h.get("channel"):
                per.setdefault(c, []).append(float(v))
    med = {}
    for c, vs in per.items():
        vs = sorted(vs)
        med[c] = round(vs[len(vs) // 2] if len(vs) % 2 else (vs[len(vs) // 2 - 1] + vs[len(vs) // 2]) / 2)
    return med, {c: len(v) for c, v in per.items()}


def _ago(secs: float) -> str:
    if secs < 90:
        return f"{max(1, round(secs))} s"
    if secs < 5400:
        return f"{round(secs / 60)} min"
    if secs < 172800:
        return f"{round(secs / 3600)} h"
    return f"{round(secs / 86400)} days"

