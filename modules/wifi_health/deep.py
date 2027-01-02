"""The thorough measurements: what an IT technician would try, one after another, with a laptop and a cable.

probe_*() measure (blocking or async, a few seconds each, only when the user asks for a check) and return plain facts.
judge_*() say what the facts mean, through three functions from module.py:
  check(area, label, value, state)                    a measured value, for the list of all values
  sign(area, label, value, state, tries, more, tech)  something that is wrong
  tip(area, label, value, tech)                       works, but could be better
A fact that could not be measured is None, and then the list says so: nothing is left out in silence.

Everything here only listens, asks and downloads a little. Nothing is changed, and no address is leased.
"""
from __future__ import annotations

import asyncio
import http.client
import ipaddress
import os
import re
import select
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import threading
import time
from collections import Counter
from pathlib import Path

WIN = sys.platform == "win32"
PINGS = 10
SITES = ("www.google.com", "www.cloudflare.com", "www.microsoft.com")
SPEED = "speed.cloudflare.com"
LOAD_S, DOWN_MAX, UP_MAX = 1.5, 30_000_000, 10_000_000     # the line is kept full this long, and never with more than this
SIZES = (1472, 1464, 1452, 1432, 1392, 1352, 1252)          # bytes in a ping; 28 more on the wire. 1472 = a full packet
LISTEN_S = 5.0
ms = lambda xs: f"{statistics.median(xs):.0f} ms" if xs else "does not answer"
lost = lambda xs, n=PINGS: f"{100 - 100 * len(xs) / n:.0f} % lost"
NOT = "could not be measured here"


def jitter(xs: list[float]) -> float:
    """How much the answer time changes from one message to the next (ms)."""
    return statistics.mean(abs(a - b) for a, b in zip(xs, xs[1:])) if len(xs) > 1 else 0.0


def quiet(fn, *args):
    """What fn returns, or None when this computer or network cannot do it."""
    try:
        return fn(*args)
    except (OSError, ValueError, subprocess.SubprocessError, http.client.HTTPException):
        return None


# ---------- single measurements (blocking) ----------
def big_ping(ip: str, size: int, timeout: float = 0.9) -> bool:
    """Does a message of this size get there and back without being cut in pieces?"""
    if WIN:
        out = subprocess.run(["ping", "-n", "1", "-w", str(int(timeout * 1000)), "-f", "-l", str(size), ip], capture_output=True, timeout=10,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
        return b"TTL=" in out.upper()
    for kind in (socket.SOCK_DGRAM, socket.SOCK_RAW):
        try:
            s = socket.socket(socket.AF_INET, kind, socket.IPPROTO_ICMP)
        except OSError:
            continue
        with s:
            s.setsockopt(socket.IPPROTO_IP, 10, 3)      # IP_MTU_DISCOVER = IP_PMTUDISC_PROBE: never cut, never guess
            data = b"netmaster" + os.urandom(7) + b"\0" * (size - 16)
            seq = int.from_bytes(os.urandom(2), "big")
            total = sum(struct.unpack(f"!{4 + size // 2}H", struct.pack("!BBHHH", 8, 0, 0, 1, seq) + data))
            total = (total >> 16) + (total & 0xFFFF)
            total = ~(total + (total >> 16)) & 0xFFFF
            try:
                s.sendto(struct.pack("!BBHHH", 8, 0, total, 1, seq) + data, (ip, 0))
            except OSError:
                return False        # larger than the network card itself sends
            end = time.monotonic() + timeout
            while (left := end - time.monotonic()) > 0 and select.select([s], [], [], left)[0]:
                got = s.recv(4096)
                if kind == socket.SOCK_RAW:
                    got = got[(got[0] & 15) * 4:]
                if got[:1] == b"\0" and got[8:24] == data[:16]:
                    return True
            return False
    raise OSError("no permission to ping")


def packet_size(ip: str) -> int:
    """The largest packet that gets through, in bytes. 0 = only small ones do."""
    for size in SIZES:
        if big_ping(ip, size) or big_ping(ip, size):
            return size + 28
    return 0


def ipv6() -> dict:
    """{"has": does this computer have an IPv6 address for the internet, "ms": how fast a connection over it opens}."""
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("2606:4700:4700::1111", 443))    # sends nothing, only chooses the address
            if not ipaddress.ip_address(s.getsockname()[0].split("%")[0]).is_global:
                return {"has": False, "ms": None}
        except OSError:
            return {"has": False, "ms": None}
    for ip in ("2606:4700:4700::1111", "2001:4860:4860::8888"):
        t = time.perf_counter()
        try:
            socket.create_connection((ip, 443), timeout=3).close()
            return {"has": True, "ms": (time.perf_counter() - t) * 1000}
        except OSError:
            pass
    return {"has": True, "ms": None}


def clock() -> float | None:
    """How many seconds wrong this computer's clock is."""
    for host in ("time.cloudflare.com", "pool.ntp.org"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(2)
                t = time.time()
                s.sendto(b"\x23" + b"\0" * 47, (host, 123))
                d = s.recv(64)
                sec, frac = struct.unpack("!II", d[40:48])
                return (t + time.time()) / 2 - (sec - 2208988800 + frac / 2**32)
        except (OSError, struct.error):
            continue
    return None


def site(host: str) -> dict:
    """Opens a website the way a browser does. {"host", "ms", "error": "" | "name" | "connect" | "certificate"}."""
    t, step = time.perf_counter(), "name"
    try:
        ip = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4]
        step = "connect"
        with socket.create_connection(ip, timeout=4) as s, ssl.create_default_context().wrap_socket(s, server_hostname=host):
            return {"host": host, "ms": (time.perf_counter() - t) * 1000, "error": ""}
    except ssl.SSLCertVerificationError:
        return {"host": host, "ms": None, "error": "certificate"}
    except OSError:
        return {"host": host, "ms": None, "error": step}


def open_web() -> int:
    """What a page that is always empty answers (204). Anything else: someone else answers in its place."""
    c = http.client.HTTPConnection("connectivitycheck.gstatic.com", timeout=4)
    try:
        c.request("GET", "/generate_204")
        return c.getresponse().status
    finally:
        c.close()


def full_line(ping, gateway: str | None) -> dict:
    """Fills the line for a moment in each direction, and measures how long everything else has to wait meanwhile.
    {"down", "up": Mbit/s, "down_ms", "up_ms", "near_ms": answer times}."""
    out: dict = {}

    def pull(n: list[int], end: float) -> None:
        c = http.client.HTTPSConnection(SPEED, timeout=6)
        try:
            c.request("GET", "/__down?bytes=25000000")
            r = c.getresponse()
            while r.status == 200 and n[0] < DOWN_MAX and time.perf_counter() < end and (chunk := r.read(65536)):
                n[0] += len(chunk)
        finally:
            c.close()

    def push(n: list[int], end: float) -> None:
        def body():
            while n[0] < UP_MAX and time.perf_counter() < end:
                n[0] += 65536
                yield b"\0" * 65536
        c = http.client.HTTPSConnection(SPEED, timeout=6)
        try:
            c.request("POST", "/__up", body=body(), encode_chunked=True, headers={"Transfer-Encoding": "chunked"})
            c.getresponse().read()
        finally:
            c.close()

    for way, work in (("down", pull), ("up", push)):
        n, start = [0], time.perf_counter()
        ts = [threading.Thread(target=quiet, args=(work, n, start + LOAD_S + 0.4), daemon=True) for _ in range(2)]
        for t in ts:
            t.start()
        time.sleep(0.4)         # the first moment is slow start
        got, near = [], []
        while time.perf_counter() < start + LOAD_S + 0.3 and any(t.is_alive() for t in ts):
            got.append(ping("1.1.1.1", 900))
            if gateway:
                near.append(ping(gateway, 900))
            time.sleep(0.05)
        for t in ts:
            t.join(8)
        took = time.perf_counter() - start
        if n[0] > 500_000:
            out |= {way: n[0] * 8 / took / 1e6, f"{way}_ms": [x for x in got if x is not None], "near_ms": out.get("near_ms", []) + [x for x in near if x is not None]}
    return out


def link(local: str | None) -> dict | None:
    """This computer's own connection: {"name", "wifi", "speed" (Mbit/s), "full", "errors", "packets", "changes"}."""
    if WIN:
        try:
            import psutil
        except ImportError:
            return None
        name = next((n for n, a in psutil.net_if_addrs().items() if any(x.address == local for x in a)), None)
        if not name:
            return None
        st, io = psutil.net_if_stats()[name], psutil.net_io_counters(pernic=True).get(name)
        return {"name": name, "wifi": bool(re.search(r"wi-?fi|wlan|wireless|trådlös", name, re.I)), "speed": st.speed, "full": st.duplex != psutil.NIC_DUPLEX_HALF,
                "errors": io.errin + io.errout if io else 0, "packets": io.packets_recv + io.packets_sent if io else 0, "changes": None}
    with open("/proc/net/route", encoding="ascii") as f:
        name = next((p[0] for line in f if (p := line.split())[1:2] == ["00000000"]), None)
    if not name:
        return None
    base = Path("/sys/class/net") / name

    def read(x: str, other=None):
        try:
            return (base / x).read_text("ascii").strip()
        except OSError:
            return other

    num = lambda x: int(read(f"statistics/{x}", "0"))
    speed = int(read("speed", "0") or 0)
    return {"name": name, "wifi": (base / "wireless").exists() or (base / "phy80211").exists(), "speed": max(speed, 0), "full": read("duplex") != "half",
            "errors": num("rx_errors") + num("tx_errors"), "packets": num("rx_packets") + num("tx_packets"), "changes": int(read("carrier_changes", "0") or 0)}


def broadcasts(name: str) -> dict | None:
    """Everything sent to everyone for some seconds: {"rate", "top": [(MAC, per second)], "sent": by us, "back": ours
    that came back, which only happens when cables form a loop}. Linux only."""
    if not hasattr(socket, "AF_PACKET"):
        return None
    me = bytes.fromhex(Path(f"/sys/class/net/{name}/address").read_text("ascii").strip().replace(":", ""))
    who, sent, back, end = Counter(), 0, 0, time.monotonic() + LISTEN_S
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as s:
        s.bind((name, 3))
        while (left := end - time.monotonic()) > 0:
            s.settimeout(left)
            try:
                d, addr = s.recvfrom(64)
            except TimeoutError:
                break
            if not d[0] & 1:        # to one receiver
                continue
            if addr[2] == 4:        # PACKET_OUTGOING
                sent += 1
            elif d[6:12] == me:
                back += 1
            else:
                who[d[6:12].hex(":")] += 1
    return {"rate": sum(who.values()) / LISTEN_S, "top": [(m, n / LISTEN_S) for m, n in who.most_common(6)], "sent": sent, "back": back}


def air_time() -> list[dict]:
    """How full the card itself finds each channel, and how much of that is not Wi-Fi: [{"mhz", "busy", "other" (%), "noise"}].
    Few cards tell."""
    if WIN:
        return []
    run = lambda *a: subprocess.run(["iw", *a], capture_output=True, text=True, timeout=10).stdout
    dev = re.search(r"Interface\s+(\S+)", run("dev"))
    return parse_air(run("dev", dev.group(1), "survey", "dump")) if dev else []


def parse_air(text: str) -> list[dict]:
    out = []
    for block in text.split("Survey data from")[1:]:
        num = lambda k: int(m.group(1)) if (m := re.search(k + r":\s+(-?\d+)", block)) else None
        active, busy = num("channel active time"), num("channel busy time")
        if (mhz := num("frequency")) and active and active >= 20 and busy is not None:
            wifi = (num("channel receive time") or 0) + (num("channel transmit time") or 0)
            out.append({"mhz": mhz, "busy": round(100 * busy / active), "noise": num("noise"),
                        "other": round(100 * max(busy - wifi, 0) / active) if wifi else None})
    return out


# ---------- the checks: measuring ----------
async def probe_internet(ctx, ping, gateway: str | None) -> dict:
    call = lambda fn, *a: ctx.to_thread(quiet, fn, *a)
    size, v6, off, web, hops, *sites = await asyncio.gather(
        call(packet_size, "1.1.1.1"), call(ipv6), call(clock), call(open_web), ctx.trace("1.1.1.1", 12), *(call(site, h) for h in SITES))
    return {"size": size, "ipv6": v6, "clock": off, "web": web, "hops": hops, "sites": [s for s in sites if s],
            "full": await call(full_line, ping, gateway)}      # last, and alone: it disturbs the others


async def probe_lan(ctx, gateway: str | None) -> dict:
    call = lambda fn, *a: ctx.to_thread(quiet, fn, *a)
    wire = await call(link, ctx.local_ip)

    async def big() -> list[bool] | None:
        got = [await call(big_ping, gateway, 1472) for _ in range(PINGS)] if gateway else [None]
        return None if None in got else got

    async def addresses():
        offers = await ctx.dhcp_offers()
        if offers == []:        # a router can be busy, and some are slow to answer: never claim a fault after one try
            offers = await ctx.dhcp_offers()
        return offers, await ctx.arp_scan()

    (offers, arp), air, large = await asyncio.gather(addresses(), call(broadcasts, wire["name"]) if wire else asyncio.sleep(0), big())
    return {"link": wire, "offers": offers, "arp": arp, "all": air, "big": large}


async def probe_one(ctx, ping, mac: str, ip: str) -> dict:
    async def small() -> list[float]:
        return [x for _ in range(20) if (x := await ctx.to_thread(ping, ip, 900)) is not None]

    async def large() -> list[bool] | None:
        got = [await ctx.to_thread(quiet, big_ping, ip, 1472) for _ in range(PINGS)]
        return None if None in got else got

    a, b, arp, names = await asyncio.gather(small(), large(), ctx.arp_scan(ip), ctx.to_thread(ctx.top_domains, ip, 1, 200))
    return {"mac": mac, "ip": ip, "pings": a, "big": b, "arp": arp, "names": names}


# ---------- the checks: what it means ----------
def history(ctx, days: int = 7) -> list[dict]:
    """What has failed again and again lately (one or two times says nothing), from NetMaster's own alerts."""
    try:
        return ctx.db.query("SELECT title, COUNT(*) AS n, MAX(ts) AS ts FROM events WHERE category = 'disruption' AND severity IN ('warning', 'critical') AND ts > ? "
                            "GROUP BY title HAVING n > 2 ORDER BY n DESC LIMIT 6", (time.time() - days * 86400,))
    except Exception:
        return []


def private(ip: str) -> bool:
    return any(ipaddress.ip_address(ip) in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def judge_internet(m, net: dict, check, sign, tip) -> None:
    """More about the internet than if it works. Faults are only told when the connection itself is up."""
    A, works = "internet", net["router"] and net["internet"]
    x = net["deep"]
    if works and net["far"]:
        j = jitter(net["far"])
        check(A, "Evenness (jitter)", f"{j:.1f} ms", "degraded" if j > 30 else "up")
        if j > 30:
            sign(A, "The answer time jumps up and down", "Calls, meetings and games can stutter even though the speed is good.", "degraded",
                 ["Check again when nobody uses the internet. If it still jumps, ask your internet provider about a fault."], tech=[("Evenness (jitter)", f"{j:.1f} ms")])
    full, idle = x.get("full") or {}, statistics.median(net["far"]) if net["far"] else None
    for way, label in (("down", "Speed in this check, down"), ("up", "Speed in this check, up")):
        check(A, label, f"{full[way]:.0f} Mbit/s" if way in full else NOT, "up" if way in full else "")
    wait = {w: statistics.median(full[f"{w}_ms"]) - idle for w in ("down", "up") if idle is not None and full.get(f"{w}_ms")}
    if wait:
        worst = max(wait.values())
        check(A, "Extra delay when the line is full", " · ".join(f"{t:+.0f} ms {'down' if w == 'down' else 'up'}" for w, t in wait.items()), "degraded" if worst >= 100 else "up")
        if worst >= 100:
            sign(A, "Everything waits when someone uses the whole line", "One big download or backup makes calls, games and websites slow for everyone else. Technicians call it bufferbloat.", "degraded",
                 ["Turn on QoS in the main router, and set its limit to about 90 % of your speed."],
                 tech=[("Delay when idle", f"{idle:.0f} ms"), *((f"Delay with full line, {w}", ms(full[f'{w}_ms'])) for w in wait), ("Delay to the router meanwhile", ms(full.get("near_ms")))])
    size = x.get("size")
    check(A, "Largest packet that gets through", NOT if size is None else f"{size} bytes" if size else "only small ones", "" if size is None else "up" if size else "degraded" if works else "")
    sites = x.get("sites") or []
    for s in sites:
        check(A, s["host"], f"opens · {s['ms']:.0f} ms" if not s["error"] else {"name": "the name is not found", "connect": "does not open", "certificate": "its certificate is not accepted"}[s["error"]],
              "up" if not s["error"] else "down" if works else "")
    bad = [s for s in sites if s["error"]]
    off = x.get("clock")
    check(A, "This computer's clock", NOT if off is None else f"{abs(off):.1f} seconds wrong", "" if off is None else "degraded" if abs(off) > 30 else "up")
    if works:
        if off is not None and abs(off) > 30:
            sign(A, "The clock on NetMaster's computer is wrong", "Secure websites and logins stop working when the clock is wrong.", "degraded",
                 ["Turn on automatic time in the computer's settings."], tech=[("This computer's clock", f"{abs(off):.1f} seconds wrong")])
        if x.get("web") and x["web"] != 204:
            sign(A, "Something answers in place of the websites", "It can be a login page from the internet provider, or a filter.", "degraded",
                 ["Open a website without https in a browser, for example http://neverssl.com, and see what comes up."], tech=[("HTTP answer", x["web"])])
        if sites and len(bad) == len(sites) and all(s["error"] == "connect" for s in bad):
            sign(A, "Websites do not open", "The internet answers, but connections to websites are stopped on the way.", "down",
                 ["Only large packets disappear. Lower the MTU in the main router to 1400 and check again." if size == 0 else
                  "Look for a firewall, a filter or a VPN in the router, and turn it off for a moment."], tech=[("Largest packet that gets through", NOT if size is None else size or "only small ones")])
        elif bad and any(s["error"] == "certificate" for s in bad):
            sign(A, "The certificates of websites are not accepted", "Either the clock is wrong, or something on the way opens the encrypted traffic.", "down",
                 ["Check the clock first. Then look for a filter or an antivirus that inspects https."], tech=[("Websites", ", ".join(s["host"] for s in bad))])
    v6 = x.get("ipv6")
    check(A, "IPv6", NOT if not v6 else "not used" if not v6["has"] else f"works · {v6['ms']:.0f} ms" if v6["ms"] is not None else "has an address but does not work", "" if not v6 or not v6["has"] else "up" if v6["ms"] is not None else "degraded")
    if works and v6 and v6["has"] and v6["ms"] is None:
        sign(A, "IPv6 is turned on but does not work", "Devices try it first and then wait before they use the old way, so websites and apps start slowly.", "degraded",
             ["Restart the main router. If it does not help, turn off IPv6 in it."])
    hops = x.get("hops")
    check(A, "The way to the internet", " → ".join(f"{h['ip']} ({h['ms']} ms)" for h in hops) if hops else NOT, "up" if hops and works else "")
    if hops and not net["internet"]:
        check(A, "The last that answers", hops[-1]["ip"])
    # Many internet providers use private addresses too, so the router's own address decides when it is known.
    outside = next((ip for c in m.controllers() if (ip := getattr(c, "public_ip", None))), None)
    if hops and len(hops) > 1 and hops[0]["ip"] == m.ctx.gateway and (private(outside) if outside else hops[1]["ip"].startswith("192.168.")):
        tip(A, "Two routers after each other (double NAT)", "Games, video calls and access from outside can have trouble. Set the internet provider's box to bridge mode, or your own router to access point mode.",
            [("First router", hops[0]["ip"]), ("Second router", hops[1]["ip"])])
    if hops and any(ipaddress.ip_address(h["ip"]) in ipaddress.ip_network("100.64.0.0/10") for h in hops):
        check(A, "Shared public address (CGNAT)", "yes, so nothing at home can be reached from outside")
    slow = [(ip, t) for ip, t in net["lookup_ms"].items() if t > 150 and (ip == net["dns"] or not net["dns"])]
    if works and slow:
        sign(A, "Name lookups are slow", "Every new website and app has to wait for them.", "degraded",
             ["Choose a faster DNS server, such as 1.1.1.1 or 8.8.8.8, in the DNS filter." if net["dns"] else "Choose a faster DNS server, such as 1.1.1.1 or 8.8.8.8, in the main router."],
             tech=[("DNS server", ip) for ip, _ in slow] + [("Answer time", f"{t:.0f} ms") for _, t in slow])
    try:
        guard = m.ctx.status()["security"]["dns"]
    except (AttributeError, KeyError, TypeError):
        guard = None
    if guard and guard.get("last_check"):
        check(A, "DNS answers", "changed by someone" if guard["problems"] else "correct", "down" if guard["problems"] else "up")
        if guard["problems"]:
            sign(A, "The DNS answers are wrong", "Known names lead to other addresses than they should. Someone may send you to fake sites.", "down",
                 ["Check the DNS servers in the main router, and change the router's password."], tech=[("DNS answers", p) for p in guard["problems"][:4]])
    for h in history(m.ctx):
        check(A, h["title"], f"{h['n']} times in 7 days · last {time.strftime('%Y-%m-%d %H:%M', time.localtime(h['ts']))}", "degraded" if h["n"] >= 5 else "")


def judge_lan(m, f: dict, check, sign, tip) -> None:
    A, ctx = "lan", m.ctx
    wire = f.get("link")
    if not wire:
        check(A, "NetMaster's own connection", NOT)
    else:
        rate = 100 * wire["errors"] / wire["packets"] if wire["packets"] else 0
        speed = f"{wire['speed']} Mbit/s" if wire["speed"] else "speed unknown"
        bad = not wire["wifi"] and (rate > 0.1 and wire["errors"] > 100 or not wire["full"])
        check(A, "NetMaster's own connection", f"{'Wi-Fi' if wire['wifi'] else 'cable'} · {speed} · {wire['errors']} errors", "degraded" if bad else "up")
        tech = [("Network card", wire["name"]), ("Speed", speed), ("Both ways at once (full duplex)", "yes" if wire["full"] else "no"), ("Errors", f"{wire['errors']} of {wire['packets']} packets"),
                *([("Cable lost and found", f"{wire['changes']} times")] if wire["changes"] is not None else [])]
        if wire["wifi"]:
            tip(A, "NetMaster is connected with Wi-Fi", "Then it measures its own Wi-Fi too. Connect its computer with a cable for reliable results.", tech)
        elif bad:
            sign(A, "The cable to NetMaster's computer has faults", "Messages get damaged on the way.", "degraded", ["Change the cable, and try another port in the router or switch."], tech=tech)
        elif 0 < wire["speed"] <= 100:
            tip(A, "The cable to NetMaster's computer only runs at 100 Mbit/s", "Usually a damaged or old cable, or an old switch. Change the cable, or try another port. Some small computers cannot go faster.", tech)
    big = f.get("big")
    check(A, "Full-size packets to the router", NOT if big is None else f"{lost([b for b in big if b])}", "" if big is None else "degraded" if sum(big) < PINGS * 0.8 else "up")
    near = m.facts.get("internet", {}).get("near")
    if big is not None and sum(big) < PINGS * 0.8 and (near is None or len(near) >= PINGS * 0.9) and any(big):
        sign(A, "Large packets get lost at home", "Small messages reach the router but large ones get damaged. It is usually a bad cable or switch.", "degraded",
             ["Change the cable between NetMaster's computer and the router, and try without the switch."], tech=[("Full-size packets to the router", lost([b for b in big if b]))])
    offers = f.get("offers")
    if offers is None:
        check(A, "Who hands out addresses (DHCP)", NOT)
    else:
        by = {o["server_id"]: o for o in offers if o.get("server_id")}
        check(A, "Who hands out addresses (DHCP)", " · ".join(by) or "nobody answered", "up" if len(by) == 1 else "down" if by else "" if wire and wire["wifi"] else "degraded")
        for ip, o in by.items():
            check(A, f"Addresses from {ip}", f"router {o.get('router') or '?'} · DNS {o.get('dns') or '?'}")
        if not by and wire and wire["wifi"]:
            pass        # some access points do not let this question through from a device on Wi-Fi
        elif not by:
            sign(A, "Nobody hands out addresses (DHCP)", "Devices that connect now get no address, and the others lose theirs after a while.", "degraded",
                 ["Turn on the DHCP server in the main router, or restart it."])
        elif len(by) > 1:
            sign(A, "Two devices hand out addresses (DHCP)", "Some devices get wrong settings and lose the internet now and then. Common cause: a second router that is not in access point mode.", "down",
                 ["Turn off the DHCP server in the one that is not your main router, or set it to access point mode."], tech=[("DHCP server", f"{ip} · {o.get('src_mac') or '?'}") for ip, o in by.items()])
        elif (o := next(iter(by.values()))).get("router") and ctx.gateway and ctx.gateway not in str(o["router"]):
            sign(A, "Devices are sent to the wrong router", "The address server tells devices to use another router than the one NetMaster uses.", "degraded",
                 ["Check the gateway in the DHCP settings."], tech=[("DHCP server", next(iter(by))), ("Gives the router", o["router"]), ("Main router", ctx.gateway)])
    arp = f.get("arp")
    if arp is None:
        check(A, "Address conflicts", NOT)
    else:
        own: dict[str, set] = {}
        for ip, mac in arp:
            own.setdefault(ip, set()).add(mac)
        twice = {ip: macs for ip, macs in own.items() if len(macs) > 1}
        check(A, "Address conflicts", ", ".join(twice) or "none", "degraded" if twice else "up")
        check(A, "Addresses in use", f"{len(own)} of 254", "degraded" if len(own) > 230 else "up")
        for ip, macs in twice.items():
            sign(A, f"Two devices answer on {ip}", "If they really have the same address, both lose contact now and then. It can also be a Wi-Fi extender that answers for the device.", "degraded",
                 ["If one of them has a fixed address, change it to automatic, or to one that is free."], tech=[("MAC address", f"{x} · {device_name(ctx, x)}") for x in sorted(macs)])
        if len(own) > 230:
            sign(A, "The addresses are almost used up", "New devices may not get one.", "degraded", ["Shorten the lease time in the router's DHCP settings, or make its address range larger."], tech=[("Addresses in use", len(own))])
    every = f.get("all")
    if not every:
        check(A, "Traffic to everyone, and loops", NOT)
        return
    loop, much = every["back"] >= 10 and every["back"] >= every["sent"], every["rate"] > 200
    check(A, "Traffic to everyone", f"{every['rate']:.0f} per second", "degraded" if much or loop else "up")
    check(A, "Cable loops", "signs of one" if loop else "none", "down" if loop else "up")
    top = [(device_name(ctx, mac), f"{n:.0f} per second · {mac}") for mac, n in every["top"]]
    if loop:
        sign(A, "Cables seem to form a loop", "What NetMaster sends comes back to it. A loop can stop the whole network.", "down",
             ["Look for a cable with both ends in the same switch or router, or an access point that is connected both with a cable and as an extender."], tech=[("Sent", every["sent"]), ("Came back", every["back"])])
    elif much and not m.flooded():
        sign(A, "Too much traffic to everyone", "Every device has to listen to it, and Wi-Fi sends it slowly.", "degraded",
             ["Unplug the one that sends most for two minutes, and check again."], tech=top)


def device_name(ctx, mac: str) -> str:
    d = ctx.devices().get(mac.lower()) or {}
    return d.get("name") or d.get("hostname") or d.get("vendor") or "unknown"


def judge_use(m, check, sign) -> None:
    """Who uses the connection right now, as the router tells it."""
    rows = []
    for mac, d in m.ctx.devices().items():
        t = m.ctx.traffic(mac) or {}
        down, up = (float(t.get(k) or 0) * 8 / 1e6 for k in ("down", "up"))
        if down + up >= 0.5:
            rows.append((down, up, d.get("name") or d.get("hostname") or d.get("vendor") or d.get("ip") or mac))
    rows.sort(key=lambda r: -(r[0] + r[1]))
    for down, up, name in rows[:5]:
        check("devices", name, f"uses {down:.1f} Mbit/s down · {up:.1f} Mbit/s up")
    try:
        line = m.ctx.status()["speedtest"]["last"]
        most = (line["down_mbps"] or 0, line.get("up_mbps") or 0)
    except (AttributeError, KeyError, TypeError):
        return
    for down, up, name in rows[:1]:
        if most[0] and down > most[0] * 0.7 or most[1] and up > most[1] * 0.7:
            sign("devices", f"{name} uses most of the connection", "Everything else becomes slow until it is done.", "degraded", ["Pause what it does, or limit it in the router."],
                 tech=[("Uses now", f"{down:.0f} Mbit/s down · {up:.0f} Mbit/s up"), ("Latest speed test", f"{most[0]:.0f} Mbit/s down · {most[1]:.0f} Mbit/s up")])


def judge_air(m, air: dict, own: list[dict], check, sign, tip) -> None:
    """What the card hears besides the channels: disturbance that is not Wi-Fi, and how the own networks are protected."""
    for s in air.get("air") or []:
        if s["other"] is None and s["noise"] is None:
            continue
        label = f"Radio at {s['mhz']} MHz"
        check("channels", label, " · ".join([f"{s['busy']} % busy"] + ([f"{s['other']} % is not Wi-Fi"] if s["other"] is not None else []) + ([f"noise {s['noise']} dBm"] if s["noise"] is not None else [])),
              "degraded" if (s["other"] or 0) > 30 else "up")
        if (s["other"] or 0) > 30:
            sign("channels", "Something that is not Wi-Fi disturbs", "It can be a microwave oven, a wireless camera, a baby monitor or a bad power supply.", "degraded",
                 ["Turn off such devices one at a time near NetMaster's computer, and check again."], tech=[(label, f"{s['other']} % is not Wi-Fi")])
    safe: dict[str, set] = {}
    for n in own:
        sec, name = n.get("sec"), n.get("ssid") or n["mac"]
        check("channels", f"Network {name}", " · ".join([f"channel {n['ch']}"] + ([f"{n['signal']:.0f} dBm"] if n.get("signal") is not None else []) + ([f"{n['width']} MHz"] if n.get("width") else [])
                                                         + ([f"security {sec}"] if sec else []) + ([f"{n['stations']} devices"] if n.get("stations") is not None else [])))
        if sec and n.get("ssid"):
            safe.setdefault(n["ssid"], set()).add(sec)
    for name, kinds in safe.items():
        if kinds & {"WEP", "TKIP"}:
            tip("routers", f"Old security on {name}", "It limits the whole network to 54 Mbit/s and is easy to break. Choose WPA2 (AES) or WPA3 in the router.", [("Security", ", ".join(sorted(kinds)))])
        elif len(kinds) > 1:
            tip("routers", f"Different security on {name}", "The routers use the same network name but different security, so devices lose contact when they move between them. Choose the same in all.", [("Security", ", ".join(sorted(kinds)))])


def group_of(m, ip: str) -> dict | None:
    """The part of the network a device is in, and how it is there."""
    return next((g for g in m.groups if g["id"] == m.where.get(ip)), None)


def judge_one(m, f: dict, check, sign, tip) -> None:
    """One device the user has trouble with."""
    A, ctx, name, ip = "one", m.ctx, f["name"], f["ip"]
    t = ctx.traffic(f["mac"]) or {}
    got, big, signal = f["pings"], f["big"], t.get("signal") if isinstance(t.get("signal"), (int, float)) and -100 < t["signal"] < 0 else None
    loss, j = 100 - 5 * len(got), jitter(got)
    rest = group_of(m, ip)
    there = bool(got) or bool(f["arp"])
    weak = signal is not None and signal <= -75
    check(A, "Device", f"{name} · {ip} · {f['mac']}")
    check(A, "Answer", f"{ms(got)} · {loss} % lost" if got else "does not answer", "down" if not got else "degraded" if loss > 10 else "up")
    if got:
        check(A, "Evenness (jitter)", f"{j:.1f} ms", "degraded" if j > 50 else "up")
        check(A, "Full-size packets", NOT if big is None else lost([b for b in big if b]), "" if big is None else "up" if sum(big) >= PINGS * 0.8 else "degraded")
    check(A, "Is it on the network", NOT if f["arp"] is None and not got else "yes" if there else "no", "" if f["arp"] is None and not got else "up" if there else "down")
    check(A, "Signal", f"{signal:.0f} dBm" if signal is not None else "the router does not tell", "" if signal is None else "degraded" if weak else "up")
    if t.get("ap"):
        check(A, "Access point", str(t["ap"]))
    if rest:
        check(A, rest["label"], f"{rest['up']} of {rest['of']} answer", rest["state"])
    try:
        stopped = f["mac"] in ctx.paused()
    except AttributeError:
        stopped = False
    names = f["names"]
    asked, blocked = (sum(x.get(k) or 0 for x in names or []) for k in ("n", "blocked"))
    check(A, "Sites it looked up in the last hour", NOT if names is None else f"{asked} lookups · {blocked} blocked")
    tech = [("IP address", ip), ("MAC address", f["mac"]), ("Answer", f"{ms(got)} · {loss} % lost"), ("Signal", f"{signal:.0f} dBm" if signal is not None else None)]
    if stopped:
        sign(A, f"The internet is paused for {name}", "It was paused in NetMaster or in the router.", "down", ["Turn its internet on again in the device list."], tech=tech)
    if len({x for _, x in f["arp"] or []}) > 1:
        sign(A, f"Two devices answer on {ip}", "If they really have the same address, both lose contact now and then. It can also be a Wi-Fi extender that answers for the device.", "degraded",
             ["If one of them has a fixed address, change it to automatic, or to one that is free."], tech=[("MAC address", x) for _, x in f["arp"]])
    if not got:
        if rest and rest["state"] == "down":
            sign(A, f"{name} cannot be reached, like the others on the same Wi-Fi", "So the fault is not in the device. Look at the other results for the cause.", "down", tech=tech)
        elif there:
            sign(A, f"{name} is on the network but does not answer", "Many phones and computers do not answer on purpose. If it does not work, the fault is probably in the device itself.", "degraded", ["Restart it."], tech=tech)
        elif f["arp"] is None:
            sign(A, f"{name} does not answer", "It is turned off, asleep or out of reach.", "down", ["Check that it has power. Then restart it."], tech=tech)
        elif t.get("conn") and t["conn"] != "wired":
            sign(A, f"{name} has lost contact", "The router says it is connected, but it does not answer at all.", "down", ["Restart the device. If it happens again, restart the access point it uses."], tech=tech)
        else:
            sign(A, f"{name} is not on the network", "It is turned off, asleep or out of reach, or has the wrong Wi-Fi password.", "down",
                 ["Check that it has power. Then restart it.", "If it still does not come back, connect it to the Wi-Fi again in its app."], tech=tech)
    elif loss > 10 or j > 50:
        if weak:
            sign(A, f"{name} has a weak signal", "Messages get lost on the way.", "degraded", ["Move it or an access point closer, or use 2.4 GHz, which reaches further."], tech=tech)
        elif rest and rest["state"] != "up":
            sign(A, f"{name} has bad contact, like others on the same Wi-Fi", "So the fault is not in the device. Look at the other results for the cause.", "degraded", tech=tech)
        else:
            sign(A, f"{name} has bad contact", "Others on the same network answer well, so the fault is in the device or where it stands.", "degraded", ["Restart it. If it has a cable, change it. Otherwise move it a little."], tech=tech)
    else:
        if big is not None and 0 < sum(big) < PINGS * 0.5:      # none at all: many devices refuse them on purpose
            sign(A, f"Large packets do not reach {name}", "Small messages arrive but large ones get lost. Video and updates can stop.", "degraded", ["Change its cable, or move it closer to the access point."], tech=tech)
        if weak:
            tip(A, f"{name} has a weak signal", "It works, but slowly, and it slows down others. Move it or an access point closer.", tech)
    if asked >= 20 and blocked > asked * 0.5:
        sign(A, f"The DNS filter stops most of what {name} looks for", "If an app in it does not work, this can be why.", "degraded", ["Look at what is blocked in the DNS filter, and allow what the app needs."], tech=[("Sites it looked up in the last hour", f"{asked} lookups · {blocked} blocked")])
