"""Wi-Fi health: faults that hit many devices at once.

Two measurements, a few seconds every other minute:
  1. Does each device that should be online answer a ping? Grouped by how the router says it is connected, so a radio
     that has stopped passing traffic shows as "0 of 21 answer" while the rest works.
  2. How many discovery messages (mDNS and SSDP, sent to everyone) pass per second, and from whom? Wi-Fi must send
     those slowly enough for every device to hear, so a flood fills the 2.4 GHz band.

Tools under Network → Wi-Fi, run only when asked for:
  - Find the fault: checks the router, internet, name lookups, every Wi-Fi band and how busy the channels are, and says
    what the results point to and what to try first.
  - Did it help?: measures before and after a change, for the same devices.

  - Try to fix it: with a router module that can control the Wi-Fi, does the steps by itself, the gentlest first, and
    measures after each. It stops at the first that helps. Wi-Fi it turns off is always turned on again.

  - Make the Wi-Fi faster: looks at both bands and every setting the router has for them (see SETTINGS), and suggests
    only what is likely to make a difference. With a router module that can change them it does it by itself, measures before and after, and
    puts everything back if devices lose contact.

Apart from the last two it only listens, pings and scans.

Works together with other modules (see the top of netmaster/sdk.py):
  - "wifi": every module that provides it has its routers included in the repair and in Make the Wi-Fi faster
  - "wifi_scan": used when this computer's Wi-Fi card cannot be read here; "zigbee": its channel is kept free
  - collect("wifi_advice"): other modules add their own advice with contribute():
    {"wifi_advice": [{"label", "value", "state", "good": True when it is fine already}]}
"""
from __future__ import annotations

import asyncio
import itertools
import json
import re
import select
import socket
import subprocess
import sys
import time
from collections import Counter

from urllib.parse import urlsplit

from netmaster.sdk import Busy, Context, ModuleBase

ping_once, dns_query = Context.ping, Context.dns_query

GROUPS = {"2g": "Wi-Fi 2.4 GHz on the main router", "5g": "Wi-Fi 5 GHz on the main router",
          "6g": "Wi-Fi 6 GHz on the main router", "other": "Cable and other access points", "all": "All devices"}
BANDS = {"2g": "2.4 GHz", "5g": "5 GHz", "5g_2": "5 GHz (second)", "6g": "6 GHz"}
PLACE = {"place": "network/wifi", "place_label": "Wi-Fi"}
DISCOVERY = (("224.0.0.251", 5353), ("239.255.255.250", 1900))
LISTEN_S, LIVE_S = 8, 600
ONLINE_S = 900          # a device seen this recently should be there
KNOWN_S = 7 * 86400     # a device that answered within this time is expected to answer
FEW = 5                 # fewer devices than this say nothing about a whole band
ROUNDS = 2              # alert after this many bad rounds in a row
OFF_S, CYCLE_S, BACK_S, SETTLE_S, PAUSE_S = 100, 10, 150, 60, 5     # the repair: how long things stay off and may take


def main_ok(ctl: list[dict]) -> bool:
    return any(c["bands"] for c in ctl)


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


def channel_of(mhz: float) -> int | None:
    f = int(mhz)
    return 14 if f == 2484 else (f - 2407) // 5 if f < 2484 else (f - 5000) // 5 if f < 5950 else None


def parse_radio(text: str) -> list[dict]:
    """Networks with channel and how busy the channel is, from `iw scan` or Windows' netsh (in any language)."""
    nets: list[dict] = []
    for raw in text.splitlines():
        line = raw.strip()
        if m := re.match(r"BSS ([0-9a-f:]{17})", line) or re.match(r"BSSID \d+\s*:\s*([0-9a-fA-F:]{17})", line):
            nets.append({"mac": m.group(1).lower(), "ch": None, "busy": None, "signal": None, "width": 20})
        elif not nets:
            continue
        elif m := re.match(r"freq: (\d+)", line):
            nets[-1]["ch"] = channel_of(int(m.group(1)))
        elif m := re.match(r"signal: (-[\d.]+)", line):
            nets[-1]["signal"] = float(m.group(1))
        elif m := re.search(r":\s*(\d+)\s*%$", line):
            nets[-1]["signal"] = int(m.group(1)) / 2 - 100      # Windows' percent back to dBm
        elif re.match(r"\* secondary channel offset: (above|below)", line):
            nets[-1]["width"] = 40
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


# ---------- choosing channels ----------
BLOCKS = (36, 52, 100)      # 80 MHz each; the last two are shared with radar, so the router listens a minute first
WORTH = 20                  # how much less disturbance a new channel must give. Below that a change is only trouble


# The router's less common settings: name -> (the value it should have, or a test, what the user reads, why).
# "{r}" is the router, or the router and band. Only those the router itself says it has are looked at.
SETTINGS = {
    "modern": ("on", "Turn on faster Wi-Fi on {r}", "It is set to the old kind of Wi-Fi with at most 54 Mbit/s. Old devices can still connect."),
    "beamforming": ("on", "Turn on beamforming on {r}", "Aims the signal at each device, so it reaches further and gets faster."),
    "wmm": ("on", "Turn on WMM on {r}", "Without it Wi-Fi 4, 5 and 6 cannot go faster than old 54 Mbit/s Wi-Fi."),
    "shortgi": ("on", "Turn on Short GI on {r}", "Shorter pauses between the radio's symbols. Gives up to a tenth more speed."),
    "mu_mimo": ("on", "Turn on MU-MIMO on {r}", "Lets the router send to several devices at the same time instead of one by one."),
    "ofdma": ("on", "Turn on OFDMA on {r}", "Lets several Wi-Fi 6 devices share each transmission, so many devices wait less."),
    "ofdma_mimo": ("all", "Turn on OFDMA and MU-MIMO on {r}", "Lets the router send to several devices at the same time instead of one by one."),
    "airtime": ("on", "Turn on Airtime Fairness on {r}", "Gives every device the same time, so a slow device does not hold up the fast ones."),
    "beacon": ("100", "Normal beacon interval (100) on {r}", "Another value makes devices lose contact or wastes airtime."),
    "dtim": ("1", "Normal DTIM interval (1) on {r}", "A high value makes devices that sleep between messages answer slowly."),
    "rts": ("2346", "Normal RTS threshold (2346) on {r}", "A low value makes the router ask for permission before almost every packet."),
    "frag": ("2346", "Normal fragment size (2346) on {r}", "A low value cuts every packet in pieces, which costs a lot of speed."),
    "zerowait": ("on", "Turn on Zero-Wait DFS on {r}", "The router can change to a free 5 GHz channel without a pause."),
}
NAMES = {"modern": "Wi-Fi 4", "beamforming": "beamforming", "wmm": "WMM", "shortgi": "Short GI", "mu_mimo": "MU-MIMO", "ofdma": "OFDMA", "ofdma_mimo": "OFDMA and MU-MIMO", "airtime": "Airtime Fairness",
         "beacon": "beacon", "dtim": "DTIM", "rts": "RTS", "frag": "fragments", "zerowait": "Zero-Wait DFS", "boost": "NAT Boost", "twt": "Target Wake Time"}
# These can help but have a downside, so they are never part of "Do it for me"
CAREFUL = {
    "boost": ("on", "Turn on NAT Boost on {r}", "The router passes internet traffic on in hardware, which matters with a fast connection. It restarts, and its own traffic control (QoS) may stop working."),
    "twt": ("on", "Turn on Target Wake Time on {r}", "Saves battery in new phones and frees airtime. Some older smart home devices do not like it."),
}


def disturbs(band: str, a: int, b: int) -> int:
    """0 = far apart, 1 = the same channel (they take turns), 2 = partly the same (they destroy each other's messages)."""
    if band == "5g":
        block = lambda c: next((i for i, (lo, hi) in enumerate(((36, 48), (52, 64), (100, 112), (116, 128), (132, 144), (149, 161))) if lo <= c <= hi), c)
        return int(block(a) == block(b))
    return 1 if a == b else 2 if abs(a - b) < 5 else 0


def best_channels(band: str, own: list[dict], foreign: list[dict], zigbee: int | None) -> dict[int, int]:
    """Which of our own networks should move, and where: {index: channel}. Tries every combination, since they disturb each other."""
    picks = (1, 6, 11) if band == "2g" else BLOCKS

    def allowed(n: dict) -> list[int]:
        """Those this router can use, when its module tells. Another router's are not known."""
        offers = (n["ctl"] or {}).get("channels")
        return [p for p in picks if offers is None or str(p) in offers]

    def strong(n: dict) -> int:
        s = n["signal"]
        return 10 if s is None else 30 if s >= -67 else 15 if s >= -78 else 5 if s >= -88 else 0

    def alone(ch: int) -> float:
        x = sum(strong(n) * disturbs(band, ch, n["ch"]) for n in foreign)
        if band == "2g" and zigbee and abs(2405 + 5 * (zigbee - 11) - (2407 + 5 * ch)) < 11:
            x += 40
        return x

    def cost(chs) -> float:
        return sum(map(alone, chs)) + sum(15 * disturbs(band, a, b) for a, b in itertools.combinations(chs, 2))

    # those NetMaster can change itself first; at most five, or there are too many combinations
    idx = sorted(range(len(own)), key=lambda i: not own[i]["ctl"])[:5]
    now = [n["ch"] for n in own]
    best, best_sum = now, cost(now)
    for combo in itertools.product(*((now[i], *(p for p in allowed(own[i]) if disturbs(band, p, now[i]) != 1)) for i in idx)):
        chs = now[:]
        for i, c in zip(idx, combo):
            chs[i] = c
        # a change costs a little, more when the user has to do it, and radar channels a little too
        total = cost(chs) + sum((8 if own[i]["ctl"] else 15) + (12 if band == "5g" and chs[i] > 48 else 0) for i in idx if chs[i] != now[i])
        # between equals: the one that helps most even if the user never gets to their part
        total += cost([c if own[i]["ctl"] else now[i] for i, c in enumerate(chs)]) / 1000
        if total < best_sum:
            best, best_sum = chs, total
    return {i: best[i] for i in idx if best[i] != now[i]} if cost(now) - cost(best) >= WORTH else {}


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
        self.better: dict | None = None     # what "Make the Wi-Fi faster" found
        self.tuned: list[dict] = []
        self.tune_verdict: tuple[str, str, str] | None = None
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
            return urlsplit(self.ctx.provider("dns").settings["url"]).hostname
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
        nets = await call(self.scan)
        own = {_mac(m) for m in self.ctx.devices()}
        asks = []       # silent devices whose questions still arrive: their way out works, the way back does not
        for g in self.groups:
            for (name, ip) in g["silent"] if g["id"] in ("2g", "5g", "6g", "all") else []:
                n = sum(x.get("n") or 0 for x in await call(self.ctx.top_domains, ip, 1, 40) or [])
                if n >= 100:
                    asks.append((name, n))
        await self.reach()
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
        heard = {"2g" if n["ch"] <= 14 else "5g" for n in mine if _mac(n["mac"]) == _mac(self.router_mac())} if self.router_mac() else set()

        flood = self.rate is not None and self.rate > self.num("flood", 50, 5)
        senders = [n for n, _, r in self.top if r > 5][:4]
        down = [g for g in self.groups if g["state"] == "down" and g["id"] in ("2g", "5g", "6g", "all")]
        weak = [g for g in self.groups if g["state"] != "up" and g not in down]
        if (why := self.blocked_by()) and not main_ok(ctl):
            signs.append(row("NetMaster cannot control the router now", why, "degraded"))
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
                    tries.append("NetMaster can do that by itself with a router from TP-Link or NETGEAR: fill in the access point under Settings → Modules.")
        for ch, c in full:
            if c["other"]:
                signs.append(row(f"Wi-Fi channel {ch}", "It is almost full, and other networks use it too.", "degraded"))
                tries.append("Choose a channel with fewer networks in the router's settings.")
            else:
                signs.append(row(f"Wi-Fi channel {ch}", "It is almost full, but no other network uses it. The traffic seems to come from your own network, so another channel will hardly help.", "degraded"))
        for g in down:
            if chans and g["id"] in ("2g", "5g") and g["id"] not in heard:
                signs.append(row("Not measured", f"NetMaster's computer does not hear the main router's {BANDS[g['id']]} network, so it cannot tell how full that channel is.", ""))
        for u in self.unread():
            checks.append(row(f"{u['name']} {BANDS.get(u['band'], u['band'])}", f"the router did not tell · {u['why']}", "degraded"))
        if down and router and main:
            tries.append("If nothing helps, the main router's radio may be broken.")
        elif down and router:
            tries.append("Restart the main router. If the same band stays silent with nothing flooding it, the router's radio may be broken.")
        self.offers = self.plan(main, others, router, internet, down, flood, {"2g" if ch <= 14 else "5g" for ch, _ in full})
        if (down or flood or not internet) and not ctl:
            tries.append("NetMaster can do the repair by itself with a router from TP-Link or NETGEAR: add or update its module under Settings → Modules.")
        for g in weak:
            signs.append(row(g["label"], "Some devices answer slowly or not at all.", "degraded"))
        if not signs:
            signs.append(row("No fault found", "Everything that was checked works.", "up"))
        return {"at": time.time(), "checks": checks, "signs": signs, "tries": list(dict.fromkeys(tries))}

    # ---------- the repair ----------
    def control(self) -> list[dict]:
        """Routers whose Wi-Fi a router module can turn off and on, or that it can restart."""
        return [{**c, "mod": m} for m in self.controllers() for c in m.wifi_control()]

    def controllers(self) -> list:
        """Modules that can control a router's Wi-Fi. "router" too: an older TP-Link module does not say "wifi"."""
        return [m for m in dict.fromkeys([*self.ctx.providers("wifi"), *self.ctx.providers("router")]) if hasattr(m, "wifi_control")]

    def unread(self) -> list[dict]:
        return [u for m in self.controllers() if hasattr(m, "unread") for u in m.unread()]

    def scan(self) -> list[dict]:
        """The networks around: from this computer's card, or from another module that can scan."""
        if nets := scan_radio():
            return nets
        for m in self.ctx.providers("wifi_scan"):
            try:
                if nets := [{"mac": n["bssid"], "ch": ch, "busy": n.get("busy"), "signal": n["signal"], "width": n.get("width") or 20}
                            for n in m.scan_wifi() if (ch := channel_of(n["freq"]))]:
                    return nets
            except Exception as e:
                self.ctx.log.info("scan: %s", e)
        return []

    def blocked_by(self) -> str:
        """Why a router module that could control the Wi-Fi does not get in, in its own words."""
        return next((m.last_error for m in self.controllers() if m.last_error), "")

    async def reach(self) -> None:
        """Before a tool starts: if the router did not let NetMaster in the last time, try again now instead of waiting."""
        if self.blocked_by() or self.unread():
            for m in self.controllers():
                if hasattr(m, "reach"):
                    try:
                        await self.ctx.to_thread(m.reach)
                    except Exception as e:
                        self.ctx.log.warning("router: %s", e)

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
                if b in ids or b in full:
                    add("cycle", main, [b], f"Restart only {GROUPS.get(b, BANDS.get(b, b))}", "about 2 minutes")
        if flood and internet:
            for c in others:
                if c["bands"]:
                    add("off", c, c["bands"], f"Turn off the Wi-Fi on {c['name']} for a moment, to see if the fault comes from a device there", "about 3 minutes")
            for b in ("5g", "2g"):
                if main and b in main["bands"] and self.flood_by[b] > 5 and b not in ids:
                    add("off", main, [b], f"Turn off {GROUPS[b]} for a moment, to see if the fault comes from a device there", "about 3 minutes")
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

    # ---------- make the Wi-Fi faster ----------
    def radios(self) -> list[dict]:
        return [{**r, "mod": m} for m in self.controllers() if hasattr(m, "wifi_settings") for r in m.wifi_settings()]

    def zigbee(self) -> int | None:
        """The Zigbee channel, when a module knows it."""
        return next((ch for m in self.ctx.providers("zigbee") if (ch := m.zigbee_channel())), None)

    def advise(self, nets: list[dict]) -> dict:
        """What could be better: {"at", "do": NetMaster can do it, "maybe": it can do it but it has a downside, "self": the user does it, "good": what is fine already}."""
        do, maybe, todo, good, bands = [], [], [], [], {"2g": "2.4 GHz", "5g": "5 GHz"}
        row = lambda label, value, state="": {"label": label, "value": value, "state": state}
        radios, devs = self.radios(), self.ctx.devices()
        known = {_mac(m): (d.get("name") or d.get("hostname") or d.get("vendor") or d.get("ip") or m, d.get("ip")) for m, d in devs.items()}
        hosts = {r["host"] for r in radios}
        for band, label in bands.items():
            heard = [n for n in nets if (n["ch"] <= 14) == (band == "2g")]
            own = [{"ch": r["now"], "name": f"{r['name']} {label}", "ctl": r, "signal": None, "width": r["width"]} for r in radios if r["band"][:2] == band and r["now"]]
            seen = set()
            for n in heard:
                name, ip = known.get(_mac(n["mac"]), (None, None))
                if name and ip not in hosts and (ip, n["ch"]) not in seen:     # several names in one router are one radio
                    seen.add((ip, n["ch"]))
                    own.append({"ch": n["ch"], "name": f"{name} {label}", "ctl": None, "signal": n["signal"], "width": None})
            foreign = [n for n in heard if _mac(n["mac"]) not in known]
            move = best_channels(band, own, foreign, self.zigbee())
            for i, n in enumerate(own):
                near = [o for j, o in enumerate(own) if j != i and disturbs(band, n["ch"], o["ch"])]
                far = [o for o in foreign if disturbs(band, n["ch"], o["ch"])]
                why = f"It disturbs your own {near[0]['name']} on channel {near[0]['ch']}." if near else f"{len(far)} other networks use the same space." if far else \
                    "It gets further from your Zigbee network."
                if i in move:
                    if n["ctl"]:
                        do.append(self.step_for(n["ctl"], "channel", str(move[i]), f"Channel {n['ch']} → {move[i]} on {n['name']}", why))
                    else:
                        todo.append(row(f"Channel {n['ch']} → {move[i]} on {n['name']}", why + " Change it in that router's settings."))
                else:
                    good.append(row(n["name"], f"channel {n['ch']} is a good choice", "up"))
            for n in own:
                r = n["ctl"]
                if not r:
                    continue
                wide = any(_mac(x["mac"]) in known and x["ch"] == r["now"] and x["width"] > 20 for x in heard)
                if band == "2g" and (r["width"] == "40" or r["width"] == "auto" and wide) and (len(own) > 1 or foreign or self.zigbee()):
                    do.append(self.step_for(r, "width", "20", f"Narrower channel (20 MHz) on {n['name']}", "40 MHz takes most of the band, so networks disturb each other more. 20 MHz is steadier, above all for smart home devices."))
                if band == "5g" and r["width"] == "80" and "160" in r.get("widths", ()) and not [o for o in foreign if o["signal"] and o["signal"] >= -78]:
                    maybe.append(self.step_for(r, "width", "160", f"Widest channel (160 MHz) on {n['name']}", "Doubles the top speed for the newest devices close by. It reaches less far and shares space with radar, so it can go quiet for a minute."))
                if band == "5g" and r["width"] in ("20", "40"):
                    do.append(self.step_for(r, "width", "80", f"Wider channel (80 MHz) on {n['name']}", "Gives two to four times the top speed for phones and computers nearby."))
                if r["power"] == "low":
                    do.append(self.step_for(r, "power", "high", f"Stronger signal on {n['name']}", "The signal is set to low, so it does not reach as far as it can."))
                elif r["power"] == "middle":
                    maybe.append(self.step_for(r, "power", "high", f"Stronger signal on {n['name']}", "The signal is set to medium. High reaches further, but disturbs your other access points more if they are close."))
        for r in radios:            # every other setting the router has, per band and for the whole router
            label = BANDS.get(r["band"])
            name, fine = f"{r['name']} {label}" if label else r["name"], []
            for key, value in r.get("more", {}).items():
                plain = key.removeprefix("all_")
                want, text, why = SETTINGS.get(plain) or CAREFUL.get(plain) or (None, "", "")
                if want is None or value == want or plain == "rts" and value == "2347" or plain == "dtim" and value in ("2", "3"):
                    if want:
                        fine.append(NAMES[plain])
                elif plain == "zerowait" and not any(x["band"].startswith("5g") and (x["now"] or 0) > 48 and x["host"] == r["host"] for x in radios):
                    pass            # only matters on the channels shared with radar
                else:
                    (maybe if plain in CAREFUL else do).append(self.step_for(r, key, want, text.replace("{r}", name), why))
            if fine:
                good.append(row(name, "right already: " + ", ".join(fine), "up"))
            if r.get("more", {}).get("smart") == "on":
                todo.append(row(f"Smart Connect is on in {r['name']}", "Both bands have the same name and the router chooses for each device. If smart home devices have trouble connecting, turn it off in the router."))
        for u in self.unread():
            todo.append(row(f"{u['name']} {BANDS.get(u['band'], u['band'])}", f"the router did not tell · {u['why']}", "degraded"))
        for a in self.ctx.collect("wifi_advice"):
            (good if a.get("good") else todo).append(row(a["label"], a.get("value", ""), a.get("state", "")))
        weak = sorted(((d.get("name") or d.get("hostname") or d.get("vendor") or d.get("ip"), t["signal"]) for m, d in devs.items()
                       if (t := self.ctx.traffic(m) or {}) and isinstance(t.get("signal"), (int, float)) and -100 < t["signal"] <= -75), key=lambda x: x[1])
        if weak:
            todo.append(row("Devices with a weak signal", "They slow down everyone else on the same Wi-Fi. Move them or an access point closer: " + ", ".join(str(n) for n, _ in weak[:5])))
        if any(c["id"] == "firmware" and c["ok"] is False for m in self.ctx.providers("router") for c in getattr(m, "audit", None) or []):
            todo.append(row("Update the router", "There is a newer version of its software. Install it from the router's web page or app."))
        if not radios:
            why = self.blocked_by()
            todo.insert(0, row("NetMaster cannot control the router now", why) if why else
                        row("Let NetMaster do it", "NetMaster can change this by itself in a router from TP-Link or NETGEAR: add or update its module under Settings → Modules."))
        return {"at": time.time(), "do": do, "maybe": maybe, "self": todo, "good": good}

    @staticmethod
    def step_for(r: dict, what: str, value: str, text: str, why: str) -> dict:
        return {"key": f"{r['host']}:{r['band']}:{what}", "r": r, "what": what, "to": value, "text": text, "why": why}

    def flooded(self) -> bool:
        return self.rate is not None and (self.rate > self.num("flood", 50, 5) or any(g["state"] == "down" for g in self.groups))

    async def look(self, step) -> None:
        await self.measure()
        step(1)
        await self.reach()
        self.better = self.advise(await self.ctx.to_thread(self.scan))

    def lost(self, now: dict) -> bool:
        """Have devices that answered before the change gone silent?"""
        return any(b["up"] - a["up"] >= max(2, b["of"] * 0.2) for b, a in zip(self.base["groups"], now["groups"]))

    async def optimize(self, step, key: str) -> None:
        todo = [o for o in self.better["do"] if not key] or [o for o in self.better["do"] + self.better["maybe"] if o["key"] == key]
        parts: dict[tuple, list] = {}       # everything for one radio at once, so its Wi-Fi only restarts once
        for o in todo:
            parts.setdefault((o["r"]["host"], o["r"]["band"]), []).append(o)
        call, done = self.ctx.to_thread, []
        self.tuned, self.tune_verdict, self.quiet = [], None, True

        def say(label: str, seconds: float, n: int = 1) -> None:
            self.busy = {"label": label, "step": n, "of": len(parts) + 2, "started": time.time(), "seconds": seconds}
            self.panel_rev += 1

        try:
            say("Measuring how it is now", 10)
            self.base = None
            await self.measure()
            if self.flooded():
                self.tune_verdict = ("Fix the fault first", "Something is wrong with the network now, so nothing was changed. Use Find the fault.", "degraded")
                return
            self.base = self.picture()
            ms = {g["id"]: g["ms"] for g in self.groups}
            for i, group in enumerate(parts.values(), 2):
                say("Changing the router's settings", 150 if any(o["what"] == "boost" for o in group) else 25, i)
                for err, lot in await self.change(group):
                    if not err:
                        done.append(lot[0]["r"])
                    self.tuned += [{"label": o["text"], "value": err or "Done", "state": "down" if err else "up"} for o in lot]
                self.panel_rev += 1
            if not done:
                self.tune_verdict = ("Nothing was changed", "See below why. Then try again.", "down")
                return
            say("Waiting for the devices to come back", BACK_S, len(parts) + 2)
            end = time.monotonic() + BACK_S
            while True:
                await asyncio.sleep(PAUSE_S)
                await self.measure()
                if not (bad := self.lost(self.picture(self.base))) or time.monotonic() > end:
                    break
            if bad:
                say("Putting everything back", 40, len(parts) + 2)
                ok = await self.put_back(done)
                self.tune_verdict = ("Put back as it was", "Some devices did not come back after the change, so NetMaster undid it.", "degraded") if ok else \
                    ("Could not put everything back", "Press Put back how it was to try again.", "down")
                return
            for g in self.groups:
                if g["id"] in ("2g", "5g", "other") and ms.get(g["id"]) is not None and g["ms"] is not None:
                    self.tuned.append({"label": g["label"], "value": f"Answer time {ms[g['id']]} ms before · {g['ms']} ms now", "state": ""})
            self.tune_verdict = ("Done", "All devices came back. If something works worse later, press Put back how it was.", "up")
        finally:
            self.quiet, self.base = False, None
            self.bad.clear()
        self.better = self.advise(await call(self.scan))

    async def change(self, group: list[dict]) -> list[tuple[str, list[dict]]]:
        """Sets everything for one radio. If the router refuses, one at a time, so one setting does not stop the rest."""
        async def one(lot: list[dict]) -> str:
            r = lot[0]["r"]
            try:
                await self.ctx.to_thread(lambda: r["mod"].tune(r["where"], r["band"], **{o["what"]: o["to"] for o in lot}))
                return ""
            except Busy as e:
                return str(e) or "Busy"
            except Exception as e:
                return str(e) or type(e).__name__
        err = await one(group)
        if not err or len(group) == 1 or "did not accept" not in err or "not certain" in err:
            return [(err, group)]
        return [(await one([o]), [o]) for o in group]

    async def put_back(self, radios: list[dict]) -> bool:
        ok = True
        for host, band in dict.fromkeys((r["host"], r["band"]) for r in radios):
            r = next(x for x in radios if (x["host"], x["band"]) == (host, band))
            try:
                await self.ctx.to_thread(r["mod"].restore, r["where"], r["band"])
            except Exception as e:
                ok = False
                self.tuned.append({"label": f"{r['name']} {BANDS.get(band, '')}".strip(), "value": str(e) or type(e).__name__, "state": "down"})
        return ok

    async def undo(self, step) -> None:
        self.tuned = []
        ok = await self.put_back([r for r in self.radios() if r["changed"]])
        self.tune_verdict = ("Put back as it was", "The router has the same Wi-Fi settings as before NetMaster changed them.", "up") if ok else \
            ("Could not put everything back", "Press Put back how it was to try again.", "down")
        self.better = None

    def faster(self) -> dict:
        b, done = self.better, self.tune_verdict
        undo = [self.button("put_back", "", "Put back how it was", "Yes, put it back")] if any(r["changed"] for r in self.radios()) else []
        one = {"id": "optimize", **PLACE, "title": "Make the Wi-Fi faster", "rows": [], "sections": [],
               "actions": [{"id": "look", "label": "Check again" if b else "See what can be better", "style": "primary"}, *undo],
               "note": "Looks at both bands: channels, width, signal and the router's advanced settings. Suggests only what is likely to make a difference. Takes about 20 seconds and changes nothing."}
        if done:
            one["rows"].append({"label": done[0], "value": done[1], "state": done[2]})
        if self.tuned:
            one["sections"].append({"id": "tuned", "title": "What NetMaster did", "open": True, "rows": self.tuned})
        if not b or self.quiet:
            return one
        one |= {"note": "", "subtitle": f"Checked {time.strftime('%H:%M:%S', time.localtime(b['at']))}"}
        if self.flooded():
            one["rows"].append({"label": "Fix the fault first", "value": "Something is wrong with the network now. Use Find the fault before you change anything here.", "state": "degraded"})
        elif b["do"]:
            one["actions"] = [self.button("optimize", "", "Do it for me", "Yes, start", style="primary"), {"id": "look", "label": "Check again"}, *undo]
        elif not done and not self.unread():
            one["rows"].append({"label": "Nothing to change", "value": "NetMaster found no setting that would make a clear difference.", "state": "up"})
        if b["do"]:
            one["sections"].append({"id": "do", "title": "What NetMaster can do by itself", "open": True,
                                    "note": "The Wi-Fi disappears for up to a minute while the router changes. NetMaster measures before and after, and puts it back if devices do not return.",
                                    "rows": [{"label": o["text"], "value": o["why"], **({} if self.busy or self.flooded() else {"actions": [self.button("optimize", o["key"], "Only this", "Yes, start")]})} for o in b["do"]]})
        if b["maybe"]:
            one["sections"].append({"id": "maybe", "title": "Can be tried, but has a downside", "open": not b["do"],
                                    "note": "Not part of Do it for me. Try one at a time. NetMaster puts it back if devices do not return.",
                                    "rows": [{"label": o["text"], "value": o["why"], **({} if self.busy or self.flooded() else {"actions": [self.button("optimize", o["key"], "Only this", "Yes, start")]})} for o in b["maybe"]]})
        if b["self"]:
            one["sections"].append({"id": "self", "title": "What you can do yourself", "open": True, "rows": b["self"]})
        if b["good"]:
            one["sections"].append({"id": "good", "title": "Already good", "rows": b["good"]})
        return one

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
        one = {"id": "troubleshoot", **PLACE, "title": "Find the fault", "rows": [],
               "actions": [] if busy else [{"id": "find", "label": "Check again" if f else "Find the fault", "style": "primary"}],
               "note": "Checks the router, the internet, name lookups and the Wi-Fi, and says what the fault points to. Takes about 20 seconds and changes nothing."}
        if f:
            fix = [self.button("fix", "", "Try to fix it", "Yes, start", style="primary")] if self.offers and not busy else []
            if fix:
                one["actions"] = [*fix, {"id": "find", "label": "Check again"}]
            done = self.verdict
            one |= {"note": "", "subtitle": f"Checked {when(f['at'])}", "rows": [
                *([{"label": done[0], "value": done[1], "state": done[2]}] if done else []), *([] if self.quiet and self.busy_in == "troubleshoot" else f["signs"])], "sections": [
                *([{"id": "tried", "title": "What NetMaster tried", "open": True, "rows": self.tried}] if self.tried else []),
                *([{"id": "offers", "title": "What NetMaster can do by itself", "open": not done,
                    "note": "Try to fix it does these in order and stops at the first that helps. Wi-Fi that is turned off is always turned on again.",
                    "rows": [{"label": o["text"], "value": o["takes"], **({} if busy else {"actions": [self.button("fix", o["key"], "Only this", "Yes, start")]})}
                             for o in self.offers]}] if self.offers else []),
                *([{"id": "try", "title": "What you can try yourself, one thing at a time", "open": not self.offers or bool(done and done[2] != "up"),
                    "note": "Measure with Did it help? before and after, so you know what made the difference.",
                    "rows": [{"label": str(i), "value": t} for i, t in enumerate(f["tries"], 1)]}] if f["tries"] else []),
                {"id": "checks", "title": "What was checked", "badge": f"{len(f['checks'])} checks", "rows": f["checks"]}]}
            if self.quiet and self.busy_in == "troubleshoot":   # during the repair the old findings no longer hold
                one["sections"] = [s for s in one["sections"] if s["id"] == "tried"]
        two = {"id": "compare", **PLACE, "title": "Did it help?", "rows": []}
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
        three = self.faster()
        for p in (one, three, two):
            if busy:
                p["actions"] = []
                if self.busy_in == p["id"]:
                    p["progress"] = busy
            elif p["id"] in self.failed:
                p["rows"] = [{"label": "The measurement failed", "value": self.failed[p["id"]], "state": "down"}, *p["rows"]]
        return [one, three, two]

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

    def attention(self) -> list[dict]:
        """On top of the Overview, with the way to the tool that finds the fault."""
        return [{"label": r["label"], "value": r["value"], "state": "down", "panel": "troubleshoot"} for r in self.rows() if r["state"] == "down"]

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
        over = {"id": "wifi-health", "tab": "overview", "link": {"tab": "network", "label": "Find the fault", "panel": "troubleshoot"}, "title": "Wi-Fi health", "subtitle": sub, "rows": rows, "sections": secs,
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
        if action_id == "look":
            self.tune_verdict, self.tuned = None, []
            self.start("optimize", [("Asking every device and counting messages", 10), ("Measuring the Wi-Fi channels", 6)], self.look)
            return " "
        if action_id in ("optimize", "put_back"):
            key = value or ""
            if action_id == "optimize" and (not self.better or not (key or self.better["do"]) or key and key not in [o["key"] for o in self.better["do"] + self.better["maybe"]]):
                raise ValueError("Check what can be better again first")
            if time.time() - self.armed.get(f"{action_id}/{key}", 0) > 20:
                self.armed[f"{action_id}/{key}"] = time.time()
                self.panel_rev += 1
                return "Press again to start"
            self.armed.clear()
            if action_id == "optimize":
                self.start("optimize", [("Measuring how it is now", 10)], lambda step: self.optimize(step, key))
            else:
                self.start("optimize", [("Putting everything back", 40)], self.undo)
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
