"""Wi-Fi health: faults that hit many devices at once.

Two measurements, a few seconds every other minute:
  1. Does each device that should be online answer a ping? Grouped by how the router says it is connected, so a radio
     that has stopped passing traffic shows as "0 of 21 answer" while the rest works.
  2. How many discovery messages (mDNS and SSDP, sent to everyone) pass per second, and from whom? Wi-Fi must send
     those slowly enough for every device to hear, so a flood fills the 2.4 GHz band.

Two tools under Tools, run only when asked for:
  - Find the fault: checks the router, internet, name lookups, every Wi-Fi band and how busy the channels are, and says
    what the results point to and what to try first.
  - Did it help?: measures before and after a change, for the same devices.

  - Try to fix it: with a router module that can control the Wi-Fi, does the steps by itself, the gentlest first, and
    measures after each. It stops at the first that helps. Wi-Fi it turns off is always turned on again.

Apart from the last one it only listens, pings and scans.
"""
from __future__ import annotations

import asyncio
import json
import re
import select
import socket
import subprocess
import sys
import time
from collections import Counter

from urllib.parse import urlsplit

from netmaster.probes import dns_query, ping_once
from netmaster.sdk import ModuleBase

GROUPS = {"2g": "Wi-Fi 2.4 GHz on the main router", "5g": "Wi-Fi 5 GHz on the main router",
          "6g": "Wi-Fi 6 GHz on the main router", "other": "Cable and other access points", "all": "All devices"}
DISCOVERY = (("224.0.0.251", 5353), ("239.255.255.250", 1900))
LISTEN_S, LIVE_S = 8, 600
ONLINE_S = 900          # a device seen this recently should be there
KNOWN_S = 7 * 86400     # a device that answered within this time is expected to answer
FEW = 5                 # fewer devices than this say nothing about a whole band
ROUNDS = 2              # alert after this many bad rounds in a row
OFF_S, CYCLE_S, BACK_S, SETTLE_S, PAUSE_S = 100, 10, 150, 60, 5     # the repair: how long things stay off and may take


def group_of(conn: str | None) -> str:
    c = (conn or "").lower()
    return next((g for g, keys in (("2g", ("2g", "2.4")), ("5g", ("5g", "5 ghz")), ("6g", ("6g", "6 ghz"))) if any(k in c for k in keys)), "other")


def cast_name(data: bytes) -> str:
    """The name a Google speaker was given, from its own message (a group of speakers is not one device)."""
    if b"Google Cast Group" in data:
        return ""
    i = data.find(b"fn=")
    return data[i + 3:i + data[i - 1]].decode("utf-8", "replace") if i > 0 else ""


def listen(local: str, seconds: float) -> tuple[Counter, dict[str, str]]:
    """Messages per sender, and names found in them."""
    count, names, socks = Counter(), {}, []
    try:
        for group, port in DISCOVERY:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            socks.append(s)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            # Linux: bound to the group itself, so answers meant for another program's socket are never taken from it
            s.bind(("" if sys.platform == "win32" else group, port))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + socket.inet_aton(local))
            s.setblocking(False)
        net, end = local.rsplit(".", 1)[0] + ".", time.monotonic() + seconds
        while (left := end - time.monotonic()) > 0:
            for s in select.select(socks, [], [], left)[0]:
                try:
                    data, (ip, _) = s.recvfrom(9000)
                except OSError:
                    continue
                if ip.startswith(net) and ip != local:
                    count[ip] += 1
                    if ip not in names and (n := cast_name(data)):
                        names[ip] = n
    finally:
        for s in socks:
            s.close()
    return count, names


def _mac(x: str) -> tuple:
    return tuple(x.lower().split(":")[1:5])     # a router's networks differ from its own address only in the first and last part


def parse_radio(text: str) -> list[dict]:
    """Networks with channel and how busy the channel is, from `iw scan` or Windows' netsh (in any language)."""
    nets: list[dict] = []
    for raw in text.splitlines():
        line = raw.strip()
        if m := re.match(r"BSS ([0-9a-f:]{17})", line) or re.match(r"BSSID \d+\s*:\s*([0-9a-fA-F:]{17})", line):
            nets.append({"mac": m.group(1).lower(), "ch": None, "busy": None})
        elif not nets:
            continue
        elif m := re.match(r"freq: (\d+)", line):
            f = int(m.group(1))
            nets[-1]["ch"] = 14 if f == 2484 else (f - 2407) // 5 if f < 2484 else (f - 5000) // 5 if f < 5950 else None
        elif m := re.match(r"\* channel utili[sz]ation: (\d+)/255", line):
            nets[-1]["busy"] = round(int(m.group(1)) / 2.55)
        elif m := re.search(r":\s*\d+ \((\d+)\s*%\)", line):
            nets[-1]["busy"] = int(m.group(1))
        elif nets[-1]["ch"] is None and (m := re.match(r"(?:channel|kanal|canal|频道|信道|قناة|चैनल)\s*:\s*(\d+)$", line, re.I)):
            nets[-1]["ch"] = int(m.group(1))
    return [n for n in nets if n["ch"]]


def scan_radio() -> list[dict]:
    """Empty when this computer has no Wi-Fi card that can scan."""
    try:
        if sys.platform == "win32":
            out = subprocess.run(["netsh", "wlan", "show", "networks", "mode=bssid"], capture_output=True, timeout=30,
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
            return parse_radio(out.decode("utf-8", "replace"))
        dev = re.search(r"Interface\s+(\S+)", subprocess.run(["iw", "dev"], capture_output=True, text=True, timeout=10).stdout)
        if not dev:
            return []
        p = subprocess.run(["iw", "dev", dev.group(1), "scan"], capture_output=True, text=True, timeout=40)
        if p.returncode:    # another scan is running: use what it found
            p = subprocess.run(["iw", "dev", dev.group(1), "scan", "dump"], capture_output=True, text=True, timeout=20)
        return parse_radio(p.stdout)
    except (OSError, subprocess.SubprocessError):
        return []


class Module(ModuleBase):
    def __init__(self, ctx, settings, meta):
        super().__init__(ctx, settings, meta)
        self.file = ctx.data_dir / "state.json"
        try:
            self.answered = {m: float(t) for m, t in json.loads(self.file.read_text("utf-8")).items()}
        except (OSError, ValueError, AttributeError, TypeError):
            self.answered = {}      # MAC -> when it last answered
        self.conn: dict[str, tuple[str, float]] = {}   # the router may be unreadable for a while: remember the connection
        self.names: dict[str, str] = {}
        self.groups: list[dict] = []
        self.rate, self.top, self.at, self.saved = None, [], 0.0, 0.0
        self.live_until = 0.0
        self.wake = asyncio.Event()
        self.bad: Counter = Counter()
        self.good: Counter = Counter()
        self.alerted: set[str] = set()
        self.lock = asyncio.Lock()      # one measurement at a time
        self.job: asyncio.Task | None = None
        self.busy: dict | None = None   # the tool running now, as a progress bar
        self.busy_in = ""
        self.found: dict | None = None  # what "Find the fault" found
        self.before: dict | None = None
        self.after: dict | None = None
        self.offers: list[dict] = []    # what NetMaster can do by itself about what was found
        self.base: dict | None = None   # how it was before the repair
        self.tried: list[dict] = []
        self.verdict: tuple[str, str, str] | None = None
        self.armed: dict[str, float] = {}
        self.quiet = False              # no alerts about what the repair itself causes
        self.flood_by: Counter = Counter()
        self.where: dict[str, str] = {}
        self.failed: dict[str, str] = {}
        self.oks: dict[str, bool] = {}  # MAC -> did it answer in the last round

    def num(self, key: str, default: float, low: float) -> float:
        try:
            return max(low, float(self.settings.get(key) or default))
        except (TypeError, ValueError):
            return default

    async def run(self) -> None:
        try:
            await self.rounds()
        finally:
            if self.job:
                self.job.cancel()

    async def rounds(self) -> None:
        while True:
            try:
                await self.measure()
                self.ok()
            except Exception as e:
                self.error(e)
            live = time.time() < self.live_until
            self.wake.clear()
            try:
                await asyncio.wait_for(self.wake.wait(), 2 if live else self.num("interval_min", 2, 1) * 60)
            except asyncio.TimeoutError:
                pass

    async def measure(self) -> None:
        async with self.lock:
            await self.measure_now()

    async def measure_now(self) -> None:
        now, local = time.time(), self.ctx.local_ip
        if not local:
            raise RuntimeError("No network connection")
        todo: dict[str, list[tuple[str, str]]] = {}
        by_ip = {}
        watch = {m for s in (self.before, self.base) for g in (s or {}).get("groups", []) for m in g["macs"]}   # silent ones must stay in the comparison
        for mac, d in self.ctx.devices().items():
            ip = d.get("ip")
            if not ip:
                continue
            by_ip[ip] = d
            if (c := (self.ctx.traffic(mac) or {}).get("conn")):
                self.conn[mac] = (c, now)
            if ip != local and (now - (d.get("last_seen") or 0) < ONLINE_S or mac in watch):
                c, at = self.conn.get(mac, ("", 0))
                todo.setdefault(group_of(c if now - at < 86400 else ""), []).append((mac, ip))
        if set(todo) == {"other"}:
            todo = {"all": todo["other"]}       # no router module that tells how devices are connected
        gate = asyncio.Semaphore(12)

        async def ask(ip: str) -> list[float]:
            async with gate:
                got = [await self.ctx.to_thread(ping_once, ip, 900) for _ in range(2)]
            return [x for x in got if x is not None]

        flat = [(g, mac, ip) for g, lst in todo.items() for mac, ip in lst]
        (count, names), *pings = await asyncio.gather(self.ctx.to_thread(listen, local, LISTEN_S), *(ask(ip) for _, _, ip in flat))
        self.names.update(names)
        res: dict[str, list] = {}
        for (g, mac, ip), ms in zip(flat, pings):
            known = now - self.answered.get(mac, 0) < KNOWN_S
            if ms:
                self.answered[mac] = now
            res.setdefault(g, []).append((ip, bool(ms), known or bool(ms), ms, mac))
        self.oks = {mac: bool(ms) for (_, mac, _), ms in zip(flat, pings)}
        self.groups = [self.judge(g, res[g], by_ip) for g in GROUPS if g in res]
        self.rate = round(sum(count.values()) / LISTEN_S, 1)
        self.top = [(self.name(ip, by_ip), ip, round(n / LISTEN_S, 1)) for ip, n in count.most_common(8)]
        where = {ip: g for g, _, ip in flat}
        self.where, self.flood_by = where, Counter()
        for ip, n in count.items():
            self.flood_by[where.get(ip, "other")] += n / LISTEN_S
        self.at = now
        if not self.quiet:
            self.alerts()
        self.ctx.record("messages", self.rate, "Messages to everyone", "/s")
        for g in self.groups:
            if g["of"] >= FEW:
                self.ctx.record(f"answer_{g['id']}", round(100 * g["up"] / g["of"]), g["label"], "%")
        if now - self.saved > 900:
            self.saved = now
            self.answered = {m: t for m, t in self.answered.items() if now - t < KNOWN_S}
            await self.ctx.to_thread(self.file.write_text, json.dumps(self.answered), "utf-8")
        self.panel_rev += 1

    def name(self, ip: str, by_ip: dict) -> str:
        d = by_ip.get(ip) or {}
        return d.get("name") or self.names.get(ip) or d.get("hostname") or d.get("vendor") or ip

    def judge(self, g: str, rows: list, by_ip: dict) -> dict:
        """Devices that never answer a ping are left out, unless hardly any is known to: then the whole group counts,
        so a fault that was there from the start shows too."""
        known = [r for r in rows if r[2]]
        sure = len(known) >= FEW
        use = known if sure or g not in ("2g", "all") else rows
        up, lat = sum(r[1] for r in use), sorted(x for r in use for x in r[3])
        ms = round(lat[len(lat) // 2]) if lat else None
        share = up / len(use) if use else 1
        state = "up" if len(use) < FEW else "down" if share <= 0.25 else "degraded" if share < 0.75 or (ms or 0) > 100 else "up"
        return {"id": g, "label": GROUPS[g], "up": up, "of": len(use), "ms": ms, "state": state, "share": share, "macs": [r[4] for r in use],
                "silent": [(self.name(r[0], by_ip), r[0]) for r in use if not r[1]]}

    # ---------- alerts ----------
    def turn(self, key: str, bad: bool, good: bool) -> str:
        """"on" when it has been bad, "off" when it has been good, for enough rounds in a row."""
        self.bad[key] = self.bad[key] + 1 if bad else 0
        self.good[key] = self.good[key] + 1 if good else 0
        if key not in self.alerted and self.bad[key] >= ROUNDS:
            self.alerted.add(key)
            return "on"
        if key in self.alerted and self.good[key] >= ROUNDS:
            self.alerted.discard(key)
            return "off"
        return ""

    def alerts(self) -> None:
        for g in self.groups:
            if g["id"] not in ("2g", "5g", "6g"):
                continue
            t = self.turn(g["id"], g["state"] == "down", g["of"] >= FEW and g["share"] >= 0.5)
            if t == "on":
                self.ctx.emit("disruption", "warning", f"Almost nothing answers on {g['label']}",
                              f"{g['up']} of {g['of']} devices answer. Silent: " + ", ".join(n for n, _ in g["silent"][:12]),
                              f"wifi_health:{g['id']}", kind="wifi_band_down")
            elif t == "off":
                self.ctx.emit("disruption", "info", f"Devices answer again on {g['label']}", f"{g['up']} of {g['of']} devices answer.",
                              f"wifi_health:{g['id']}", kind="wifi_band_up")
        limit = self.num("flood", 50, 5)
        t = self.turn("flood", self.rate > limit, self.rate < limit / 2)
        if t == "on":
            self.ctx.emit("disruption", "warning", "Devices are flooding the network",
                          f"{self.rate:.0f} messages per second to everyone. Most from: " + ", ".join(f"{n} ({r:.0f}/s)" for n, _, r in self.top[:5]),
                          "wifi_health:flood", kind="network_flood")
        elif t == "off":
            self.ctx.emit("disruption", "info", "The flood of messages is over", f"{self.rate:.0f} messages per second.",
                          "wifi_health:flood", kind="network_flood_over")

    # ---------- the tools ----------
    def start(self, where: str, steps: list[tuple[str, int]], work) -> None:
        if self.job and not self.job.done():
            raise ValueError("A measurement is already running")
        self.failed.pop(where, None)
        self.busy_in = where

        def step(i: int) -> None:
            self.busy = {"label": steps[i][0], "step": i + 1, "of": len(steps), "started": time.time(), "seconds": steps[i][1]}
            self.panel_rev += 1

        async def go() -> None:
            try:
                await work(step)
            except Exception as e:
                self.failed[where] = str(e) or type(e).__name__
                self.ctx.log.warning("%s failed: %s", where, e)
            finally:
                self.busy = None
                self.panel_rev += 1

        step(0)
        self.job = asyncio.create_task(go())

    def dns_host(self) -> str | None:
        """Where the DNS filter (AdGuard Home and the like) answers, when its module runs."""
        try:
            return urlsplit(self.ctx._m.provider("dns").settings["url"]).hostname
        except (AttributeError, KeyError, TypeError, ValueError):
            return None

    async def find(self, step) -> None:
        call = self.ctx.to_thread

        async def reach(ip: str) -> bool:
            return any([await call(ping_once, ip, 900) is not None for _ in range(3)])

        gw, dns = self.ctx.gateway, self.dns_host()
        router, net1, net2 = await asyncio.gather(reach(gw) if gw else asyncio.sleep(0, True), reach("1.1.1.1"), reach("8.8.8.8"))
        step(1)
        servers = list(dict.fromkeys(x for x in (dns, gw) if x))
        answers = await asyncio.gather(*(call(dns_query, ip, name) for ip in servers for name in ("www.google.com", "www.wikipedia.org")))
        lookups = {ip: any(a is not None for a in answers[i * 2:i * 2 + 2]) for i, ip in enumerate(servers)}
        step(2)
        await self.measure()
        step(3)
        nets = await call(scan_radio)
        own = {_mac(m) for m in self.ctx.devices()}
        asks = []       # silent devices whose questions still arrive: their way out works, the way back does not
        for g in self.groups:
            for (name, ip) in g["silent"] if g["id"] in ("2g", "5g", "6g", "all") else []:
                n = sum(x.get("n") or 0 for x in await call(self.ctx.top_domains, ip, 1, 40) or [])
                if n >= 100:
                    asks.append((name, n))
        self.found = self.conclude(router, net1 or net2, lookups, dns, nets, own, sorted(asks, key=lambda x: -x[1]))

    def conclude(self, router: bool, internet: bool, lookups: dict, dns: str | None, nets: list[dict], own: set, asks: list) -> dict:
        """What was checked, what it points to and what to try, the cheapest first. Says "points to": nothing here is proof."""
        checks, signs, tries = [], [], []
        ctl = self.control()
        main = next((c for c in ctl if c["host"] == self.ctx.gateway), None)
        others = [c for c in ctl if c is not main]
        row = lambda label, value, state="up": {"label": label, "value": value, "state": state}
        checks.append(row("Main router", "answers" if router else "does not answer", "up" if router else "down"))
        checks.append(row("Internet", "works" if internet else "does not answer", "up" if internet else "down"))
        for ip, good in lookups.items():
            # a router that does not answer name lookups is normal when a DNS filter does it
            if good or ip == dns or not dns:
                checks.append(row("DNS filter" if ip == dns else "Name lookups in the router", "answers" if good else "does not answer",
                                  "up" if good else "down"))
        checks += self.rows()
        mine = [n for n in nets if _mac(n["mac"]) in own]
        chans = {}
        for n in nets:
            c = chans.setdefault(n["ch"], {"own": 0, "other": 0, "busy": 0})
            c["own" if n in mine else "other"] += 1
            c["busy"] = max(c["busy"], n["busy"] or 0)
        full = [(ch, c) for ch, c in sorted(chans.items()) if c["own"] and c["busy"] >= 70]
        for ch, c in sorted(chans.items()):
            if c["own"]:
                near = f" · {c['other']} other networks" if c["other"] else " · only your own networks"
                checks.append(row(f"Wi-Fi channel {ch}", f"{c['busy']} % busy" + near,
                                  "down" if c["busy"] >= 70 else "degraded" if c["busy"] >= 50 else "up"))
        if not chans:
            checks.append(row("Wi-Fi channels", "NetMaster's computer cannot measure them", ""))
        heard_2g = any(_mac(n["mac"]) == _mac(self.router_mac()) and n["ch"] <= 14 for n in mine) if self.router_mac() else False

        flood = self.rate is not None and self.rate > self.num("flood", 50, 5)
        senders = [n for n, _, r in self.top if r > 5][:4]
        down = [g for g in self.groups if g["state"] == "down" and g["id"] in ("2g", "5g", "6g", "all")]
        weak = [g for g in self.groups if g["state"] != "up" and g not in down]
        if not router:
            signs.append(row("The main router", "It does not answer, so nothing beyond it can work.", "down"))
            tries.append("Check that the router has power and that the cable to it is in place. Then restart it.")
        elif not internet:
            signs.append(row("The internet connection", "The router answers but the internet does not.", "down"))
            tries.append("If a restart of the router does not help, ask your internet provider about a fault." if main else
                         "Restart the router. If it does not help, ask your internet provider about a fault.")
        elif lookups and not any(ok for ip, ok in lookups.items() if ip == dns or not dns):
            signs.append(row("Name lookups (DNS)", "The internet works, but names of sites cannot be looked up.", "down"))
            tries.append("Restart the DNS filter." if dns else "Restart the router.")
        for g in down:
            signs.append(row(g["label"], "The devices are connected but cannot be reached.", "down"))
            if router and internet and any(x["id"] != g["id"] and x["state"] != "down" for x in self.groups):
                signs.append(row("Not the whole network", "Other devices answer, so the fault is in this part.", ""))
        if asks:
            signs.append(row("The way back to the devices", f"{asks[0][0]} has asked for addresses {asks[0][1]} times in the last hours but cannot be reached. "
                             "So its messages get out, but the answers seem not to get back.", "degraded"))
        if flood:
            signs.append(row("Too many messages to everyone", "They can fill the Wi-Fi, but they can also be a result of the fault. Most from: " + ", ".join(senders or ["?"]), "degraded"))
            if senders:
                tries.append("Restart these in their app, or unplug them for two minutes: " + ", ".join(senders))
            if not others:
                tries.append("Turn off Wi-Fi on the other access points for two minutes, in their settings. That shows if the fault comes from a device on them.")
                if main:
                    tries.append("If the access point is a TP-Link, fill it in under Settings → Modules → TP-Link router. Then NetMaster can do that by itself.")
        for ch, c in full:
            if c["other"]:
                signs.append(row(f"Wi-Fi channel {ch}", "It is almost full, and other networks use it too.", "degraded"))
                tries.append("Choose a channel with fewer networks in the router's settings.")
            else:
                signs.append(row(f"Wi-Fi channel {ch}", "It is almost full, but no other network uses it. The traffic seems to come from your own network, so another channel will hardly help.", "degraded"))
        if down and not heard_2g and chans and any(g["id"] == "2g" for g in down):
            signs.append(row("Not measured", "NetMaster's computer does not hear the main router's 2.4 GHz network, so it cannot tell how full that channel is.", ""))
        if down and router and main:
            tries.append("If nothing helps, the main router's radio may be broken.")
        elif down and router:
            tries.append("Restart the main router. If the same band stays silent with nothing flooding it, the router's radio may be broken.")
        self.offers = self.plan(main, others, router, internet, down, flood, [c for _, c in full])
        if (down or flood or not internet) and not ctl:
            tries.append("With a TP-Link router NetMaster can do the repair by itself: add or update the module TP-Link router under Settings → Modules.")
        for g in weak:
            signs.append(row(g["label"], "Some devices answer slowly or not at all.", "degraded"))
        if not signs:
            signs.append(row("No fault found", "Everything that was checked works.", "up"))
        return {"at": time.time(), "checks": checks, "signs": signs, "tries": list(dict.fromkeys(tries))}

    # ---------- the repair ----------
    def control(self) -> list[dict]:
        """Routers whose Wi-Fi a router module can turn off and on, or that it can restart."""
        out = []
        try:
            mods = self.ctx._m.providers("router")
        except AttributeError:
            return []
        for m in mods:
            if hasattr(m, "wifi_control"):
                out += [{**c, "mod": m} for c in m.wifi_control()]
        return out

    def plan(self, main, others, router, internet, down, flood, full) -> list[dict]:
        """The steps that fit the fault, the gentlest first."""
        out = []

        def add(kind: str, c: dict, bands: list[str], text: str, takes: str) -> None:
            out.append({"key": f"{kind}:{c['host']}:{'+'.join(bands)}", "kind": kind, "c": c, "bands": bands, "text": text, "takes": takes})

        if not router:
            return []
        ids = {g["id"] for g in down}
        if main and internet:
            for b in main["bands"]:
                if b in ids or (b == "2g" and full):
                    add("cycle", main, [b], f"Restart only {GROUPS[b]}", "about 2 minutes")
        if flood and internet:
            for c in others:
                if c["bands"]:
                    add("off", c, c["bands"], f"Turn off the Wi-Fi on {c['name']} for a moment, to see if the fault comes from a device there", "about 3 minutes")
            if main and "5g" in main["bands"] and self.flood_by["5g"] > 5 and "5g" not in ids:
                add("off", main, ["5g"], f"Turn off {GROUPS['5g']} for a moment, to see if the fault comes from a device there", "about 3 minutes")
        if main and (down or not internet):
            add("restart", main, [], f"Restart the main router ({main['name']})", "about 4 minutes, without internet")
        return out

    async def online(self) -> bool:
        return any(x is not None for x in await asyncio.gather(*(self.ctx.to_thread(ping_once, ip, 900) for ip in ("1.1.1.1", "8.8.8.8"))))

    async def until_better(self, seconds: float) -> bool:
        """Measures until the devices are back, or the time is up."""
        end = time.monotonic() + seconds
        while True:
            await self.measure()
            if self.judge_change(self.base, {**self.picture(self.base), "internet": await self.online()})[0] == "helped":
                return True
            if time.monotonic() >= end:
                return False
            await asyncio.sleep(PAUSE_S)

    async def do(self, o: dict, say) -> tuple[str, str]:
        """Does one step. ("fixed" | "source" | "no", what happened)."""
        c, mod, call = o["c"], o["c"]["mod"], self.ctx.to_thread
        if o["kind"] == "restart":
            say("Restarting the router", 240)
            await call(mod.restart, c["where"])
            end = time.monotonic() + 60
            while await call(ping_once, c["host"], 900) is not None and time.monotonic() < end:
                await asyncio.sleep(1)
            end = time.monotonic() + 300
            while await call(ping_once, c["host"], 900) is None:
                if time.monotonic() > end:
                    return "stop", "The router has not come back after five minutes. Check that it has power."
                await asyncio.sleep(2)
            say("Waiting for the devices to come back", 150)
            return ("fixed", "It helped") if await self.until_better(BACK_S) else ("no", "It made no difference")
        say("Turning off the Wi-Fi", 15)
        try:
            for b in o["bands"]:
                await call(mod.hold_off, c["where"], b, OFF_S + 60)
            if o["kind"] == "cycle":
                await asyncio.sleep(CYCLE_S)
                better = False
            else:
                say("Measuring while it is off", OFF_S)
                better = await self.until_better(OFF_S)
        finally:
            for b in o["bands"]:
                try:
                    await call(mod.turn_on, c["where"], b)
                except Exception as e:      # the router module keeps trying by itself
                    self.ctx.log.warning("turn on %s %s: %s", c["name"], b, e)
        if o["kind"] == "off" and not better:
            return "no", "It made no difference"
        say("Waiting for the devices to come back", BACK_S)
        if o["kind"] == "cycle":
            return ("fixed", "It helped") if await self.until_better(BACK_S) else ("no", "It made no difference")
        # it was better while this Wi-Fi was off: is it still, now that its devices are back?
        await asyncio.sleep(SETTLE_S)
        return ("fixed", "It helped") if await self.until_better(0) else ("source", "It worked while this was off, and stopped again when it came on")

    async def repair(self, step, key: str) -> None:
        todo = [o for o in self.offers if not key or o["key"] == key]
        self.tried, self.verdict, self.quiet = [], None, True

        def say(label: str, seconds: float) -> None:
            self.busy = {"label": label, "step": len(self.tried) + 1, "of": len(todo), "started": time.time(), "seconds": seconds}
            self.panel_rev += 1

        try:
            say("Measuring how it is now", 10)
            self.base = None
            await self.measure()
            self.base = {**self.picture(), "internet": await self.online()}
            if self.judge_change(self.base, self.base)[0] == "fine":
                self.verdict = ("It works now", "Nothing is wrong any more, so nothing was changed.", "up")
                await self.find(lambda i: None)
                return
            for o in todo:
                try:
                    res, text = await self.do(o, say)
                except Exception as e:
                    res, text = "error", str(e) or type(e).__name__
                self.tried.append({"label": o["text"], "value": text, "state": {"fixed": "up", "source": "degraded", "no": ""}.get(res, "down")})
                self.panel_rev += 1
                if res == "fixed":
                    self.verdict = ("Fixed", "The devices answer again. If the fault comes back, do the same again.", "up")
                elif res == "source":
                    g = "5g" if o["c"]["host"] == self.ctx.gateway else "other"
                    who = [n for n, ip, _ in self.top if self.where.get(ip) == g][:4]
                    self.verdict = ("Found where the fault comes from", "A device on that Wi-Fi causes it. Restart or unplug one at a time, starting with: " + ", ".join(who)
                                    if who else "A device on that Wi-Fi causes it. Restart or unplug its devices one at a time.", "degraded")
                elif res == "stop":
                    self.verdict = ("The repair stopped", text, "down")
                if self.verdict:
                    if res == "fixed":
                        say("Checking how it is now", 15)
                        await self.find(lambda i: None)     # so the page shows how it is now
                    return
            if all(t["state"] == "down" for t in self.tried):
                self.verdict = ("The repair could not be done", "See below why. Then try again.", "down")
            else:
                self.verdict = ("It is not fixed yet", "Nothing NetMaster can do by itself helped. Go on with the suggestions below.", "degraded")
        finally:
            self.quiet, self.base = False, None
            self.bad.clear()

    def button(self, aid: str, value: str, label: str, sure: str, **more) -> dict:
        armed = time.time() - self.armed.get(f"{aid}/{value}", 0) < 20
        return {"id": aid, "value": value, "label": sure if armed else label, **more, **({"style": "danger"} if armed else {})}

    def router_mac(self) -> str:
        return next((m for m, d in self.ctx.devices().items() if d.get("ip") == self.ctx.gateway), "")

    def picture(self, like: dict | None = None) -> dict:
        """How it is now. With like: for the same devices, also when they have moved to another band or access point."""
        groups = [{**g, "up": sum(self.oks.get(m, False) for m in g["macs"])} for g in like["groups"]] if like else \
            [{k: g[k] for k in ("id", "label", "up", "of", "state", "macs")} for g in self.groups if g["of"]]
        return {"at": time.time(), "rate": self.rate, "groups": groups}

    async def snap(self, step, which: str) -> None:
        if which == "before":
            await self.measure()
            self.before, self.after = self.picture(), None
        else:
            await self.measure()
            self.after = self.picture(self.before)

    def judge_change(self, before: dict, after: dict) -> tuple[str, list[dict]]:
        """("helped" | "fewer" | "same" | "fine", rows). Only looks at what was bad before: turning off Wi-Fi somewhere
        silences other devices on purpose."""
        rows, better, was_bad = [], 0, 0
        for b, a in zip(before["groups"], after["groups"]):
            bad = b["state"] != "up"
            was_bad += bad
            better += bad and (a["up"] - b["up"]) / b["of"] >= 0.25
            rows.append({"label": b["label"], "value": f"{b['up']} of {b['of']} answered before · {a['up']} of {b['of']} now",
                         "state": "up" if a["up"] >= b["of"] * 0.75 else "degraded" if a["up"] > b["of"] * 0.25 else "down"})
        if before.get("internet") is False:
            was_bad += 1
            better += bool(after.get("internet"))
        b, a, limit = before["rate"], after["rate"], self.num("flood", 50, 5)
        rows.append({"label": "Messages to everyone", "value": f"{b:.0f} per second before · {a:.0f} per second now",
                     "state": "down" if a > limit else "degraded" if a > limit / 2 else "up"})
        if better:
            return "helped", rows
        if b > limit and a < b / 2:
            return ("fewer" if was_bad else "helped"), rows
        return ("same" if was_bad or b > limit else "fine"), rows

    def compare(self) -> tuple[str, str, list[dict]]:
        res, rows = self.judge_change(self.before, self.after)
        return (*{
            "helped": ("It helped", "What you changed seems to be part of the fault. Change it back and measure again to be sure."),
            "fewer": ("Fewer messages, but the devices still do not answer", "Some devices need a few minutes to come back. Wait and measure again."),
            "fine": ("Nothing was wrong before", "Start over when the fault is there, and measure before you change anything."),
            "same": ("It made no difference", "Some devices need a few minutes to come back. If a new measurement shows the same, change it back and try the next thing."),
        }[res], rows)

    def tools(self) -> list[dict]:
        when = lambda t: time.strftime("%H:%M:%S", time.localtime(t))
        f, busy = self.found, self.busy
        one = {"id": "troubleshoot", "tab": "tools", "title": "Find the fault", "rows": [],
               "actions": [] if busy else [{"id": "find", "label": "Check again" if f else "Find the fault", "style": "primary"}],
               "note": "Checks the router, the internet, name lookups and the Wi-Fi, and says what the fault points to. Takes about 20 seconds and changes nothing."}
        if f:
            fix = [self.button("fix", "", "Try to fix it", "Yes, start", style="primary")] if self.offers and not busy else []
            if fix:
                one["actions"] = [*fix, {"id": "find", "label": "Check again"}]
            done = self.verdict
            one |= {"note": "", "subtitle": f"Checked {when(f['at'])}", "rows": [
                *([{"label": done[0], "value": done[1], "state": done[2]}] if done else []), *([] if self.quiet else f["signs"])], "sections": [
                *([{"id": "tried", "title": "What NetMaster tried", "open": True, "rows": self.tried}] if self.tried else []),
                *([{"id": "offers", "title": "What NetMaster can do by itself", "open": not done,
                    "note": "Try to fix it does these in order and stops at the first that helps. Wi-Fi that is turned off is always turned on again.",
                    "rows": [{"label": o["text"], "value": o["takes"], **({} if busy else {"actions": [self.button("fix", o["key"], "Only this", "Yes, start")]})}
                             for o in self.offers]}] if self.offers else []),
                *([{"id": "try", "title": "What you can try yourself, one thing at a time", "open": not self.offers or bool(done and done[2] != "up"),
                    "note": "Measure with Did it help? before and after, so you know what made the difference.",
                    "rows": [{"label": str(i), "value": t} for i, t in enumerate(f["tries"], 1)]}] if f["tries"] else []),
                {"id": "checks", "title": "What was checked", "badge": f"{len(f['checks'])} checks", "rows": f["checks"]}]}
            if self.quiet:                  # during the repair the old findings no longer hold
                one["sections"] = [s for s in one["sections"] if s["id"] == "tried"]
        two = {"id": "compare", "tab": "tools", "title": "Did it help?", "rows": []}
        if not self.before:
            two |= {"note": "Measures before and after you change something, so you see if it made a difference.",
                    "actions": [{"id": "before", "label": "1. Measure before", "style": "primary"}]}
        else:
            two["actions"] = [{"id": "after", "label": "Measure again" if self.after else "2. I have changed it, measure now", "style": "primary"},
                              {"id": "before", "label": "Start over from how it is now"}]
            if self.after:
                head, text, rows = self.compare()
                two |= {"subtitle": head, "note": text, "rows": rows}
            else:
                two |= {"subtitle": f"Measured before {when(self.before['at'])}",
                        "note": "Now change one thing and wait two minutes, so the devices have time to come back. Then measure again.",
                        "rows": [{"label": g["label"], "value": f"{g['up']} of {g['of']} answer", "state": g["state"]} for g in self.before["groups"]]}
        for p in (one, two):
            if busy:
                p["actions"] = []
                if self.busy_in == p["id"]:
                    p["progress"] = busy
            elif p["id"] in self.failed:
                p["rows"] = [{"label": "The measurement failed", "value": self.failed[p["id"]], "state": "down"}, *p["rows"]]
        return [one, two]

    # ---------- what the user sees ----------
    def rows(self) -> list[dict]:
        if self.rate is None:
            return []
        rows = [{"label": g["label"], "state": g["state"],
                 "value": f"{g['up']} of {g['of']} answer" + (f" · {g['ms']} ms" if g["ms"] is not None else "")} for g in self.groups if g["of"]]
        limit = self.num("flood", 50, 5)
        rows.append({"label": "Messages to everyone", "value": f"{self.rate:.0f} per second",
                     "state": "down" if self.rate > limit else "degraded" if self.rate > limit / 2 else "up"})
        return rows

    def status(self) -> dict:
        return {"rows": self.rows()}

    def panel(self) -> dict:
        rows, live = self.rows(), time.time() < self.live_until
        bad = sum(r["state"] != "up" for r in rows)
        sub = "Measuring for the first time" if not rows else "Everything looks fine" if not bad else f"{bad} need attention"
        secs = []
        if self.top:
            secs.append({"id": "top", "title": "Who sends the most messages", "open": self.rate > self.num("flood", 50, 5) / 2,
                         "note": "Messages to everyone are how devices find each other. Too many of them fill the Wi-Fi, above all on 2.4 GHz.",
                         "rows": [{"label": n, "value": f"{r:g} per second · {ip}", "state": "degraded" if r > 5 else "up"} for n, ip, r in self.top]})
        for g in self.groups:
            if g["silent"]:
                secs.append({"id": f"silent_{g['id']}", "title": g["label"], "badge": f"{len(g['silent'])} do not answer", "open": g["state"] == "down",
                             "rows": [{"label": n, "value": ip, "state": "down"} for n, ip in g["silent"]]})
        over = {"id": "wifi-health", "tab": "overview", "link": {"tab": "tools", "label": "Find the fault", "panel": "troubleshoot"}, "title": "Wi-Fi health", "subtitle": sub, "rows": rows, "sections": secs,
                "actions": [{"id": "live", "label": "Measure live for 10 minutes", **({} if live else {"style": "primary"})}],
                "note": ("Measuring all the time. " if live else "") + f"Last measured {time.strftime('%H:%M:%S', time.localtime(self.at))}" if rows else ""}
        return {"panels": [over, *self.tools()]}

    async def action(self, action_id: str, value: str | None = None) -> str:
        if action_id == "find":
            self.verdict, self.tried = None, []
            self.start("troubleshoot", [("Checking the router and the internet", 3), ("Checking name lookups", 2),
                                        ("Asking every device and counting messages", 10), ("Measuring the Wi-Fi channels", 6)], self.find)
            return " "
        if action_id == "fix":
            key = value or ""
            if not self.offers or (key and key not in [o["key"] for o in self.offers]):
                raise ValueError("Find the fault again first")
            if time.time() - self.armed.get(f"fix/{key}", 0) > 20:
                self.armed[f"fix/{key}"] = time.time()
                self.panel_rev += 1
                return "Press again to start"
            self.armed.clear()
            self.start("troubleshoot", [("Measuring how it is now", 10)], lambda step: self.repair(step, key))
            return " "
        if action_id in ("before", "after"):
            if action_id == "after" and not self.before:
                raise ValueError("Measure before you change anything first")
            self.start("compare", [("Asking every device and counting messages", 10)], lambda step: self.snap(step, action_id))
            return " "
        if action_id != "live":
            raise ValueError("This module has no such action")
        self.live_until = time.time() + LIVE_S
        self.wake.set()
        self.panel_rev += 1
        return "Measuring live"
