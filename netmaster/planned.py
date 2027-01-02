"""Restarts and Wi-Fi changes that NetMaster itself makes, so the rest of the app knows about them.

While one is going on, alerts about what it affects are held back. Those that take care of themselves are dropped, and
what is still wrong when it is over is alerted as usual: nothing is lost, it only comes a little later. Everything that
measures or changes the network also looks here, so one thing at a time touches it.
"""
from __future__ import annotations

import asyncio
import logging
import math
import re
import threading
import time
from contextlib import contextmanager
from urllib.parse import urlsplit

from .monitors import ping_once

log = logging.getLogger("netmaster.planned")

MAC = re.compile(r"(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}")
IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
BACK_S = 300        # a router that has been away longer than this has a problem
DOWN_S = 60         # one that has answered all along until then did not restart
SETTLE_S = 30       # after that it is worth measuring again
GRACE_S = 90        # the devices need this long to find their way back
WAN_S = 120         # a main router gets its internet connection back some time after it answers
SEEN_S = 660         # older than this, the list of who uses the Wi-Fi is from after the change
JOB_S = 1800        # a job that has not ended by then is not waited for


class Planned:
    def __init__(self, events, net, inventory):
        self.events, self.net, self.inventory = events, net, inventory
        self.traffic = lambda: {}           # {mac: {"ap_ip", "ap_conn", "conn", ...}}, set by app
        self.windows: dict[tuple, dict] = {}
        self.held: dict[tuple, tuple] = {}  # (source, about) -> the alert
        self.past: list[tuple[str, float, float]] = []      # (host, from, to) of the latest restarts
        self.job: dict | None = None        # what measures or changes the network now
        self._lock = threading.RLock()      # modules call from threads
        events.planned = self

    # ---------- what is going on ----------
    def _clients(self, host: str, name: str, bands: tuple) -> set[str]:
        """The devices that use this router's Wi-Fi now: MAC and IP addresses."""
        out, main = set(), self.net.gateway and self.net.gateway.host == host
        for mac, t in list(self.traffic().items()):
            ap = t.get("ap_ip") or t.get("ap")
            conn = str((t.get("ap_conn") if ap else t.get("conn")) or "").lower()
            if (ap not in (host, name) if ap else not main) or "wired" in conn:
                continue
            if bands and not any(b in conn or {"2g": "2.4", "5g": "5 ghz", "6g": "6 ghz"}[b] in conn for b in {x[:2] for x in bands}):
                continue
            out |= {mac, str((self.inventory.devices.get(mac) or {}).get("ip") or mac)}
        return out

    @contextmanager
    def expect(self, host: str, name: str, what: str = "restart", bands: tuple = (), seconds: float | None = None, wide: bool = False):
        """Around the command that causes it. what: "restart" (lasts until the router is back) or "wifi" (lasts for
        seconds, math.inf until it is turned on again, or else only while the block runs). If the command fails, nothing is expected."""
        key, now = (host, what, *bands), time.time()
        up = {t.host for t in (self.net.gateway, self.net.uplink_target) if t}
        restart = what == "restart"
        with self._lock:
            before = self.windows.get(key)
            gone = self._clients(host, name, bands) | (before["gone"] if before else set())
            if restart:
                gone |= {host} | {m for m, d in list(self.inventory.devices.items()) if d.get("ip") == host}
            w = self.windows[key] = {"host": host, "name": name, "what": what, "bands": list(bands), "start": now, "silent": False, "back": None,
                                     "until": now + (BACK_S if restart else seconds or math.inf), "gone": gone,
                                     "wide": restart and (wide or host in up), "told": not restart, "answered": None, "missed": 0}
        try:
            yield
        except BaseException:
            with self._lock:
                if self.windows.get(key) is w:
                    self.windows.pop(key)
                    if before:
                        self.windows[key] = before
            raise
        if restart:
            w["start"], w["until"] = time.time(), time.time() + BACK_S      # it begins now that the command is through
        elif seconds is None:
            w["back"] = time.time()

    def _active(self) -> list[dict]:
        with self._lock:
            return list(self.windows.values())

    def restarting(self, host: str | None = None) -> dict | None:
        """A router that is away now because of a restart (this one, or any)."""
        now = time.time()
        return next((w for w in self._active() if w["what"] == "restart" and host in (None, w["host"]) and not (w["back"] and now - w["back"] > SETTLE_S)), None)

    def affects(self, host: str, band: str | None = None) -> bool:
        """Is this router, or one band of it, expected to be away, or only just back?"""
        return any(w["wide"] or w["host"] == host and (w["what"] == "restart" or not band or not w["bands"] or band in w["bands"]) for w in self._active())

    def was_restarted(self, host: str, ts: float) -> bool:
        return self.restarting(host) is not None or any(h == host and a - 120 <= ts <= b + 300 for h, a, b in self.past)

    def working(self) -> dict | None:
        return self.job if self.job and time.time() - self.job["start"] < JOB_S else None

    def busy(self) -> str:
        """Why nothing else should touch the network now, or ""."""
        if self.working():
            return "NetMaster is checking or changing the network now. Try again when it is done."
        w = self.restarting()
        return f"{w['name']} is restarting. Try again when it is back." if w else ""

    @contextmanager
    def work(self, owner: str):
        """Around everything that measures or changes the network as a whole."""
        if self.working():
            raise ValueError(self.busy())
        mine = self.job = {"owner": owner, "start": time.time()}
        try:
            yield
        finally:
            if self.job is mine:
                self.job = None

    # ---------- alerts ----------
    def covers(self, source: str) -> bool:
        """Can an alert about this (an address, "wan" ...) come from something planned?"""
        s = str(source or "").lower()
        found = {m.replace("-", ":") for m in MAC.findall(s)} | set(IP.findall(s))
        if "://" in s:
            try:
                found.add(urlsplit(s).hostname or "")
            except ValueError:
                pass
        net = bool(found) or s in ("wan", "internet")
        return any(net and w["wide"] or found & w["gone"] for w in self._active())

    def hold(self, alert: tuple, about: str, back: bool) -> bool:
        """True when the alert should not be sent now. back: it tells that something works again."""
        category, severity, _, _, source, _ = alert
        if category not in ("disruption", "presence"):
            return False
        key = (source, about)
        if back or severity == "info":
            return self.held.pop(key, None) is not None     # it never was news
        if not self.covers(source):
            return False
        self.held[key] = alert
        return True

    # ---------- following it ----------
    async def run(self) -> None:
        while True:
            try:
                await self.tick()
            except Exception:
                log.exception("Planned restarts")
            await asyncio.sleep(2)

    async def tick(self) -> None:
        for w in self._active():
            if not w["told"]:
                w["told"] = True
                self.events.emit("system", "info", f"{w['name']} is restarting", "Started from NetMaster. Alerts that the restart causes wait until it is back.", w["host"])
            if w["what"] == "restart" and not w["back"]:
                await self._look(w)
            now = time.time()
            if w["what"] == "wifi" and not w["back"] and now - w["start"] > SEEN_S:
                if self._clients(w["host"], w["name"], tuple(w["bands"])):
                    w["back"] = now         # turned on again in the router itself
                for mac in self.traffic():  # found another way in, so if it goes away now that is news
                    w["gone"] -= {mac, str((self.inventory.devices.get(mac) or {}).get("ip"))}
            if now > (w["back"] or w["until"]) + GRACE_S if w["back"] or w["what"] != "restart" else now > w["until"]:
                self._end(w)
        for key, alert in list(self.held.items()):
            if not self.covers(alert[4]):
                self.held.pop(key, None)
                self.events.emit(*alert, about=key[1])

    async def _look(self, w: dict) -> None:
        answers = await asyncio.to_thread(ping_once, w["host"], 900) is not None
        now = time.time()
        if not answers:
            w["missed"] += 1                # one lost answer is not a restart
            w["silent"], w["answered"] = w["silent"] or w["missed"] > 1, None
        elif not w["silent"]:
            w["missed"] = 0
            if now - w["start"] > DOWN_S:
                self._drop(w)
                self.events.emit("system", "warning", f"{w['name']} did not restart", "It has answered all the time since the command was sent. "
                                 "Try again, or take out its power for ten seconds.", w["host"])
        else:
            w["answered"] = w["answered"] or now
            if w["wide"] and now - w["answered"] < WAN_S and self.net.internet:
                got = await asyncio.gather(*(asyncio.to_thread(ping_once, t.host, 900) for t in self.net.internet))
                if all(x is None for x in got):
                    return
            w["back"] = time.time()

    def _drop(self, w: dict) -> None:
        with self._lock:
            for k in [k for k, x in self.windows.items() if x is w]:
                self.windows.pop(k)

    def _end(self, w: dict) -> None:
        self._drop(w)
        if w["what"] != "restart":
            return
        self.past = [*self.past[-19:], (w["host"], w["start"], w["back"] or math.inf)]
        if not w["back"]:
            for k in [k for k in self.held if k[0] == w["host"]]:       # this says it better
                self.held.pop(k)
            self.events.emit("disruption", "critical", f"{w['name']} has not come back after the restart",
                             f"It has been away for {BACK_S // 60} minutes. Check that it has power.", w["host"], kind="restart_failed")

    def status(self) -> list[dict]:
        now = time.time()
        return [{"host": w["host"], "name": w["name"], "what": w["what"], "bands": w["bands"], "wide": w["wide"], "back": bool(w["back"]),
                 "for": round(now - w["start"])} for w in self._active()]
