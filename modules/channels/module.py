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


def parse_iw(text: str) -> list[dict]:
    nets, cur = [], None
    for raw in text.splitlines():
        line = raw.strip()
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
            cur["ssid"] = line[5:].strip()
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
        n["width_known"] = True
        out.append(n)
    return out


def parse_netsh(text: str) -> list[dict]:
    """netsh output is in the computer's language, so look at the values, not the labels."""
    nets, ssid = [], ""
    for raw in text.splitlines():
        if ":" not in raw:
            continue
        key, val = (x.strip() for x in raw.split(":", 1))
        if re.match(r"^SSID \d+$", key):
            ssid = val
        elif re.match(r"^BSSID \d+$", key) and re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", val, re.I):
            nets.append({"bssid": val.lower(), "ssid": ssid, "freq": None, "signal": None, "width": 20,
                         "width_known": False, "_band": None})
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
        return {"found": True, "channel": channel, "energy": energy, "ts": time.time()}

    # ---------- own networks ----------
    def own_ssids(self) -> set[str]:
        own = {s.strip() for s in (self.settings.get("own_ssids") or "").split(",") if s.strip()}
        for mac in self.ctx.devices():
            t = self.ctx.traffic(mac) or {}
            if t.get("ssid"):
                own.add(str(t["ssid"]))
        return own

    def _save(self) -> None:
        self.ctx.db.set_meta(META, json.dumps({"wifi": self.wifi, "wifi_ts": self.wifi_ts, "zb": self.zb}))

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
                    self.zb = await self.ctx.to_thread(self.scan_zigbee)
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
            await self.z.start_pairing(254)
            return "Zigbee is open for new devices for about 4 minutes"
        if action_id == "stop_pair":
            await self.z.end_pairing()
            return "Zigbee is closed for new devices"
        if action_id == "reconfigure":
            await self.z.reconfigure(str(value or "").lower())
            return "Checking. Wake a battery device now by pressing its button."
        if action_id == "clear_pair":
            self.z.joins.clear()
            self._changed()
            return "Cleared"
        raise ValueError("This module has no such action")

    def action_options(self, action_id: str):
        if action_id == "reconfigure" and self.z:
            return [{"value": d["ieee"], "label": d["name"]} for d in
                    sorted(list(self.z.devices.values()), key=lambda d: d["name"].lower()) if not d["coordinator"]]
        return None

    # ---------- analysis ----------
    def analyse(self) -> dict:
        own = self.own_ssids()
        nets = []
        for n in self.wifi:
            if strength(n.get("signal")) == 0 and n.get("ssid") not in own:
                continue
            band = 2 if n["freq"] < 3000 else 5 if n["freq"] < 5925 else 6
            nets.append(n | {"band": band, "own": n.get("ssid") in own, "chan": wifi_chan(n["freq"]) if band != 6 else (n["freq"] - 5950) // 5,
                             "range": (n["center"] - n["width"] / 2, n["center"] + n["width"] / 2)})
        zb_ch = self.zb.get("channel") if self.zb.get("found") else None
        energy = {int(k): v for k, v in (self.zb.get("energy") or {}).items()}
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
            state = "down" if (e or 0) >= 50 or worst >= 4 else "degraded" if (e or 0) >= 25 or worst >= 2 or ble else "up"
            parts = [f"channel {zb_ch}"] + ([f"noise {e} %"] if e is not None else [])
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
        if zb_ch:
            def zb_cost(ch):
                # your own Wi-Fi is left out: moving it is far easier than moving Zigbee
                cost = energy.get(ch, 0)
                for n in (x for x in wifi_on_zb(ch) if not x["own"]):
                    cost += (10, 20, 35)[strength(n["signal"]) - 1] if strength(n["signal"]) else 0
                if any(abs(f - zb_freq(ch)) <= 2 for f in BLE_ADV.values()):
                    cost += 5
                return cost + (3 if ch == 26 else 0)  # some Zigbee radios send weaker on 26
            best = min(ZB_CHANNELS, key=lambda c: (zb_cost(c), c not in (15, 20, 25)))
            # Changing the Zigbee channel costs a lot: sleeping battery sensors miss the change and stay behind.
            # So only suggest it when the channel is really bad and another is much better.
            if best != zb_ch and zb_cost(zb_ch) >= 60 and zb_cost(zb_ch) - zb_cost(best) >= 40:
                tips.append(f"Zigbee: channel {best} is much quieter than {zb_ch}. Changing the Zigbee channel is a last "
                            "resort: battery sensors are often asleep when the change is sent, stay on the old channel "
                            "and must be woken (press their button or reinsert the battery) or paired again. "
                            "Try moving your Wi-Fi first.")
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
        return {"nets": nets, "zb": zb_ch, "energy": energy, "findings": findings, "tips": tips}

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
        p = self._channels_panel() | {"id": "channels", "tab": "tools",
                                      "actions": [{"id": "scan", "label": "Scan now"}]}
        # "panels" (NetMaster 0.2.18+): the channels and the Zigbee tools as separate boxes on the Tools tab, the
        # Zigbee devices under Devices. Older versions only read the top level and show the channels on the Overview.
        return p | {"panels": (zha_panels(self.z) if self.z else []) + [p]}

    def _channels_panel(self) -> dict:
        if not self.wifi and not self.zb and not self.wifi_error and not self.zb_error:
            return {"title": "Wi-Fi and Zigbee channels", "note": "The first scan runs shortly.", "progress": self.busy}
        a = self.analyse()
        rows = [{"label": label, "value": " · ".join(parts), "state": st} for st, label, parts in a["findings"]]
        if self.wifi_error:
            rows.append({"label": "Wi-Fi", "value": self.wifi_error, "state": "down"})
        if self.zb_error:
            rows.append({"label": "Zigbee", "value": self.zb_error, "state": "down"})
        rows += [{"label": "Tip", "value": t, "state": ""} for t in a["tips"]]
        when = [f"Wi-Fi scanned {time.strftime('%H:%M', time.localtime(self.wifi_ts))}" if self.wifi_ts else "",
                f"Zigbee scanned {time.strftime('%Y-%m-%d %H:%M', time.localtime(self.zb['ts']))}" if self.zb.get("found") and self.zb.get("ts") else ""]
        return {"title": "Wi-Fi and Zigbee channels", "subtitle": " · ".join(w for w in when if w),
                "svg": draw(a), "rows": rows, "progress": self.busy,
                "note": "Measured where NetMaster's computer stands. Teal: your Wi-Fi. Grey: neighbours. Orange: Zigbee "
                        "(bars show the noise ZHA measured per channel). Blue ticks: Bluetooth advertising channels. "
                        "Red: overlaps with yours."}


# ---------- the ZHA tools in the panel ----------
def _zhalink():
    import importlib.util
    from pathlib import Path
    mod = sys.modules.get("netmaster_module_channels_zhalink")
    if mod:
        return mod
    spec = importlib.util.spec_from_file_location("netmaster_module_channels_zhalink", Path(__file__).with_name("zhalink.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _t(ts: float | None, secs: bool = False) -> str:
    if not ts:
        return "never"
    lt = time.localtime(ts)
    if time.strftime("%Y-%m-%d", lt) == time.strftime("%Y-%m-%d"):
        return time.strftime("%H:%M:%S" if secs else "%H:%M", lt)
    return time.strftime("%Y-%m-%d %H:%M", lt)


ROLE = {"Coordinator": "coordinator", "Router": "router", "EndDevice": "end device"}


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
    rows.append(reconf_row(r) if r else {"label": "Reporting", "value": "not checked: press Check configuration", "state": "",
                                         "actions": [{"id": "reconfigure", "label": "Check configuration", "value": ieee}]})
    return rows


def reconf_row(r) -> dict:
    binds_bad = [c for c, ok in r["binds"] if not ok]
    rep_bad = [f"{c}: {', '.join(b)}" for c, _, b in r["reports"] if b]
    nb, nr = len(r["binds"]), sum(n for _, n, _ in r["reports"])
    parts = ["1 binding" if nb == 1 else f"{nb} bindings", "1 reported value" if nr == 1 else f"{nr} reported values"]
    if binds_bad:
        parts.append("failed bindings: " + ", ".join(binds_bad))
    if rep_bad:
        parts.append("failed reporting: " + "; ".join(rep_bad))
    if r["running"]:
        parts = ["checking… wake a battery device by pressing its button"] + (parts if r["binds"] or r["reports"] else [])
        state = ""
    elif r.get("lost"):
        parts, state = ["the connection to Home Assistant closed during the check"], "degraded"
    elif not r["done"] and not r["binds"] and not r["reports"]:
        parts, state = ["no answer: the device was asleep or out of reach. Wake it and try again"], "degraded"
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
    if j["known"]:
        parts.append("already known: it joined again")
    state = {"running": "", "stuck": "down", "checking": "up", "done": "up"}[j["result"]]
    if j["result"] == "running":
        nxt = next((k for k, _ in STEPS if k not in st), "")
        parts.append({"interview": "waiting for the interview…", "configured": "waiting for the configuration…"}.get(nxt, "finishing…"))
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


def device_rows(z) -> tuple[list[dict], int]:
    rows, bad = [], 0
    now = time.time()
    for d in list(z.devices.values()):
        if d["coordinator"]:
            continue
        batt_dev = "Mains" not in d["power"] if d["power"] else False
        problems, state = [], "up"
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
        quiet_h = 25 if batt_dev else 3
        if d["available"] and d["seen"] and now - d["seen"] > quiet_h * 3600:
            problems.append("quiet for a long time")
            state = state if state == "down" else "degraded"
        if state != "up":
            bad += 1
        parts = problems + [ROLE.get(d["type"], d["type"].lower() or "device"), f"heard {_t(d['seen'])}"]
        if signal_text(d):
            parts.append(signal_text(d))
        if b is not None and not (b < 20):
            parts.append(f"battery {b} %")
        rows.append({"label": d["name"], "value": " · ".join(parts), "state": state, "key": f"dev-{d['ieee']}",
                     "detail": _raw(d), "actions": [{"id": "reconfigure", "label": "Check configuration", "value": d["ieee"]}],
                     "_o": ({"down": 0, "degraded": 1}.get(state, 2), d["name"].lower())})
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
                     "key": f"log-{key}", "detail": g["raw"] or None})
    return rows, warn, err


def _count(n: int, one: str, many: str) -> str:
    return one if n == 1 else many.format(n)


def zha_panels(z) -> list[dict]:
    """Two boxes: the Zigbee tools on the Tools tab (pairing and the log), and the device list under Devices."""
    rows, bad = device_rows(z)
    devs = " · ".join([_count(len(rows), "1 device", "{} devices")] +
                      ([_count(bad, "1 needs attention", "{} need attention")] if bad else []))
    if z.state != "ready":
        text = {"connecting": "Connecting to Home Assistant…"}.get(z.state, z.error or "ZHA is not available")
        row = [{"label": "ZHA", "value": text, "state": "" if z.state == "connecting" else "down"}]
        return ([status_panel(rows, bad, text)] if z.state != "connecting" else []) + [
                {"id": "zigbee", "tab": "tools", "title": "Zigbee (ZHA)", "rows": row},
                {"id": "zigbee-devices", "tab": "devices", "title": "Zigbee devices", "rows": row}]
    p = z.pair
    open_now = bool(p and p.get("open"))
    joins = [r for j in reversed(list(z.joins.values())) for r in join_rows(z, j)]
    acts = [{"id": "stop_pair", "label": "Stop", "style": "danger"}] if open_now else \
        [{"id": "pair", "label": "Add a Zigbee device", "style": "primary"}] + \
        ([{"id": "clear_pair", "label": "Clear the list"}] if z.joins else [])
    note = ("Open for new devices. Reset the device now (see its manual). Keep a battery device awake by pressing "
            "its button every few seconds until it says Configured.") if open_now else \
        ("Reset the device (see its manual), then press Add a Zigbee device. Each step is shown here as it happens, "
         "and the device is checked afterwards.")
    if p and not open_now and p.get("ended") in ("lost", "zha"):
        note = "Pairing ended early: " + ("the connection to Home Assistant closed." if p["ended"] == "lost" else "ZHA restarted.")
    lrows, warn, err = log_rows(z)
    log = {"id": "log", "title": "Zigbee log", "filter": True, "open": False, "rows": lrows,
           "badge": " · ".join(x for x in [_count(err, "1 error", "{} errors") if err else "",
                                           _count(warn, "1 warning", "{} warnings") if warn else ""] if x)
           or "nothing in the last 24 hours",
           "note": "ZHA's warnings and errors in plain words, repeats counted together. Messages NetMaster does "
                   "not recognise are shown as Unknown message: open Details for the original text."}
    tools = {"id": "zigbee", "tab": "tools", "title": "Zigbee (ZHA)",
             "subtitle": " · ".join(x for x in ["open for new devices" if open_now else "", devs] if x),
             "link": {"tab": "devices", "label": "Show Zigbee devices", "panel": "zigbee-devices"},
             "actions": acts, "note": note, "rows": joins, "sections": [log],
             "countdown": {"seconds": max(0, round(p["until"] - time.time())), "label": "Closes in"} if open_now else None}
    devices = {"id": "zigbee-devices", "tab": "devices", "title": "Zigbee devices", "subtitle": devs, "filter": True,
               "rows": rows, "link": {"tab": "tools", "label": "Add a Zigbee device", "panel": "zigbee"},
               "progress": check_progress(z)}
    return [status_panel(rows, bad), tools, devices]


def check_progress(z) -> dict | None:
    """The device check going on, as a progress bar with its step."""
    r = z.reconf
    if not r or not r.get("running"):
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


# ---------- drawing ----------
def _esc(s: str) -> str:
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def draw(a: dict) -> str:
    W, PAD = 760, 34
    TEAL, GREY, ORANGE, RED, BLUE, TXT = "#2bb3a3", "#8a94a6", "#f0a030", "#e5534b", "#4c8dff", "#8a94a6"
    out = []
    y0 = 0

    def band(title, lo, hi, ticks, nets, zigbee=False):
        nonlocal y0
        H = 220 if zigbee else 170
        top, base = y0 + 44, y0 + 140
        x = lambda f: PAD + (f - lo) / (hi - lo) * (W - 2 * PAD)
        g = [f'<text x="{PAD}" y="{y0 + 14}" fill="{TXT}" font-size="13" font-weight="600">{_esc(title)}</text>',
             f'<line x1="{PAD}" y1="{base}" x2="{W - PAD}" y2="{base}" stroke="{GREY}" stroke-width="1"/>']
        for ch, f in ticks:
            g.append(f'<line x1="{x(f):.1f}" y1="{base}" x2="{x(f):.1f}" y2="{base + 4}" stroke="{GREY}"/>'
                     f'<text x="{x(f):.1f}" y="{base + 15}" fill="{TXT}" font-size="10" text-anchor="middle">{ch}</text>')
        zr = (zb_freq(a["zb"]) - 1, zb_freq(a["zb"]) + 1) if a["zb"] else None
        own = [n for n in nets if n["own"]]
        labels = []
        for n in sorted(nets, key=lambda n: (n["own"], n["signal"] or -100)):
            lo_f, hi_f = n["range"]
            if hi_f < lo or lo_f > hi:
                continue
            h = max(8.0, min(1.0, ((n["signal"] or -90) + 95) / 55) * (base - top))
            x1, x2, sl = x(lo_f), x(hi_f), min(10.0, (x(hi_f) - x(lo_f)) / 5)
            bad = not n["own"] and any(overlap(n["range"], m["range"]) > 0 and strength(n["signal"]) >= 2 for m in own) \
                or (n["own"] and zr and overlap(n["range"], zr) > 0)
            col = TEAL if n["own"] else GREY
            g.append(f'<path d="M{x1:.1f},{base} L{x1 + sl:.1f},{base - h:.1f} L{x2 - sl:.1f},{base - h:.1f} L{x2:.1f},{base} Z" '
                     f'fill="{col}" fill-opacity="{0.45 if n["own"] else 0.16}" stroke="{RED if bad else col}" '
                     f'stroke-width="{2 if bad or n["own"] else 1}"/>')
            if n["own"] or strength(n["signal"]) >= 3:
                text = f'{(n["ssid"] or "?")[:18]} · {n["chan"]}'
                cx, half, ty = (x1 + x2) / 2, len(text) * 2.9 + 4, base - h - 4
                while any(abs(cx - px) < half + ph and abs(ty - py) < 11 for px, ph, py in labels):
                    ty -= 11  # move up until it is clear of the labels already drawn
                labels.append((cx, half, ty))
                g.append(f'<text x="{cx:.1f}" y="{ty:.1f}" fill="{TEAL if n["own"] else TXT}" font-size="10" '
                         f'text-anchor="middle">{_esc(text)}</text>')
        if zigbee:
            zy = base + 30
            g.append(f'<text x="{PAD}" y="{zy + 44}" fill="{ORANGE}" font-size="10">Zigbee</text>')
            for ch in ZB_CHANNELS:
                f = zb_freq(ch)
                e = a["energy"].get(ch)
                cur = ch == a["zb"]
                eh = 4 + (e or 0) / 100 * 26
                g.append(f'<rect x="{x(f) - 5:.1f}" y="{zy + 30 - eh:.1f}" width="10" height="{eh:.1f}" fill="{ORANGE}" '
                         f'fill-opacity="{0.95 if cur else 0.35}" stroke="{RED if cur and ((e or 0) >= 25 or any(overlap(n["range"], zr) > 0 for n in nets if n["own"])) else "none"}" stroke-width="2"/>'
                         f'<text x="{x(f):.1f}" y="{zy + 42}" fill="{ORANGE if cur else TXT}" font-size="{11 if cur else 9}" '
                         f'font-weight="{700 if cur else 400}" text-anchor="middle">{ch}</text>')
                if cur:
                    g.append(f'<line x1="{x(f):.1f}" y1="{top}" x2="{x(f):.1f}" y2="{zy}" stroke="{ORANGE}" stroke-dasharray="3,3"/>')
            for ch, f in BLE_ADV.items():
                g.append(f'<line x1="{x(f):.1f}" y1="{base - 10}" x2="{x(f):.1f}" y2="{base}" stroke="{BLUE}" stroke-width="2"/>'
                         f'<text x="{x(f):.1f}" y="{base - 13}" fill="{BLUE}" font-size="8" text-anchor="middle">BT {ch}</text>')
        out.extend(g)
        y0 += H

    n24 = [n for n in a["nets"] if n["band"] == 2]
    n5 = [n for n in a["nets"] if n["band"] == 5]
    band("2.4 GHz", 2398, 2490, [(c, wifi_freq(c)) for c in range(1, 14)], n24, zigbee=True)
    if n5:
        chans = sorted({n["chan"] for n in n5} | {36, 52, 100, 116, 132, 149})
        band("5 GHz", 5160, 5850, [(c, wifi_freq(c)) for c in chans], n5)
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {y0}" width="{W}" height="{y0}" ' \
           f'font-family="system-ui,Segoe UI,Arial,sans-serif">{"".join(out)}</svg>'
