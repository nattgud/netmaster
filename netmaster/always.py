"""Learns which devices are online around the clock, and alerts when one of them disappears.

Every day each device gets a share: how much of the time NetMaster could look was it online. Those that stay near 100 %
day after day are "always online". A computer that is on 6 to 18 hours never gets there. The maker (from the MAC address)
and the name only decide how sure to be first: phones are left out, computers and unknown random addresses need a whole week."""
from __future__ import annotations

import asyncio
import json
import logging
import re
import time

log = logging.getLogger("netmaster.always")
META_KEY = "always_online"
TICK_S = 30
SHARE = 22 / 24         # of a day, to count as on around the clock
DAY_TICKS = 86400 / TICK_S / 2      # a day NetMaster saw less of than half says nothing
KEEP_DAYS = 7           # whole days, today is on top of them
SURE_DAYS, UNSURE_DAYS = 3, 7
SLACK_FROM = 5          # with this many days, one may be bad: a power cut, or an evening of cleaning
GONE_S = 900            # the network is swept every five minutes, so this is about three misses
JOIN_S = 600            # others missing this long are told about in the same alert
BACK_WAIT_S = 120       # those that come back together are told about together
FORGET_S = 30 * 86400   # gone this long: it is not coming back
SAVE_S = 3600

PHONE = re.compile(r"\b(?:i?phone|ipad|ipod|android|galaxy|pixel|oneplus|redmi|mobil|mobile|telefon|surfplatta|tablet|watch)\b|iphone|ipad|"
                   r"^(?:oneplus|motorola mobility|hmd global|fairphone|oppo|guangdong oppo|vivo mobile|realme)", re.I)
COMPUTER = re.compile(r"\b(?:laptop|desktop|notebook|macbook|imac|pc|dator)\b|macbook|"
                      r"^(?:intel|dell|lenovo|lcfc|micro-star|giga-?byte|asus|acer|apple|samsung|microsoft|framework|hewlett|hp inc|compal|"
                      r"quanta|wistron|hon hai|azurewave|liteon|lite-on|cloud network|realtek|huawei|honor|xiaomi)", re.I)


def days_needed(d: dict) -> int:
    """How many days it takes to be sure about this device. 0: never."""
    texts = [str(d.get(k) or "") for k in ("name", "hostname", "vendor")]
    if any(PHONE.search(t) for t in texts):
        return 0
    return UNSURE_DAYS if d.get("randomized") or any(COMPUTER.search(t) for t in texts) else SURE_DAYS


class AlwaysOnline:
    def __init__(self, db, hub, events, inventory, net, checks, planned):
        self.db, self.hub, self.events, self.inventory = db, hub, events, inventory
        self.net, self.checks, self.planned = net, checks, planned
        try:
            data = json.loads(db.get_meta(META_KEY) or "{}")
        except ValueError:
            data = {}
        self.days: dict[str, dict[str, list[int]]] = data.get("days") or {}     # MAC -> {"2027-01-02": [online, looked]}
        self.off: set[str] = set(data.get("off") or [])         # the user does not want to know
        self.gone: dict[str, float] = data.get("gone") or {}    # MAC -> when it was last seen; told about
        self.back: dict[str, float] = {}        # MAC -> when it came back; not told yet
        self.wait: dict[str, float] = {}        # MAC -> not judged until then
        self.ready_at = time.time() + GONE_S    # nothing was seen while NetMaster was not running
        self._saved = time.time()

    # ---------- learning ----------
    def learned(self, mac: str) -> bool:
        d = self.inventory.devices.get(mac)
        need = days_needed(d) if d else 0
        today = time.strftime("%Y-%m-%d")
        good = [on / of >= SHARE for day, (on, of) in sorted(self.days.get(mac, {}).items()) if day != today and of >= DAY_TICKS][-KEEP_DAYS:]
        if not need or len(good) < need:
            return False
        return good.count(False) <= (1 if need == SURE_DAYS and len(good) >= SLACK_FROM else 0)

    def _mark(self, mac: str, d: dict) -> None:
        """What the device list shows: "on", "off" (the user's choice) or nothing."""
        new = ("off" if mac in self.off else "on") if mac in self.gone or self.learned(mac) else None
        if d.get("always") != new:
            d["always"] = new
            self.hub.publish("device", d)

    def _told_elsewhere(self, mac: str, d: dict) -> bool:
        """Another alert already tells when this one goes away."""
        return bool(d.get("watch") or any(c["mac"] == mac for c in self.checks.checks)
                    or d.get("ip") and any(t.host == d["ip"] for t in self.net.targets))

    def _save(self) -> None:
        self._saved = time.time()
        known = self.inventory.devices
        self.days = {m: v for m, v in self.days.items() if m in known}
        self.gone = {m: t for m, t in self.gone.items() if m in known}
        self.off &= set(known)
        self.db.set_meta(META_KEY, json.dumps({"days": self.days, "off": sorted(self.off), "gone": self.gone}))

    # ---------- the user ----------
    def choose(self, mac: str, on: bool) -> None:
        self.off.discard(mac) if on else self.off.add(mac)
        if d := self.inventory.devices.get(mac):
            self._mark(mac, d)
        self._save()

    def move(self, old: str, new: str) -> None:
        """The device has changed MAC address."""
        if old in self.days:
            self.days[new] = self.days.pop(old)
        if old in self.off:
            self.off = self.off - {old} | {new}
        if old in self.gone:
            self.gone[new] = self.gone.pop(old)
        self._save()

    # ---------- following ----------
    async def run(self) -> None:
        for mac, d in list(self.inventory.devices.items()):
            self._mark(mac, d)
        while True:
            await asyncio.sleep(TICK_S)
            try:
                self.tick()
            except Exception:
                log.exception("Always online")

    def tick(self) -> None:
        now, gw = time.time(), self.net.gateway
        if self.net.local_down or gw and gw.state == "down":
            self.ready_at = now + GONE_S        # the network itself is the problem, and has its own alert
        if now < self.ready_at:
            return
        today, missing, changed = time.strftime("%Y-%m-%d"), [], False
        for mac, d in list(self.inventory.devices.items()):
            if self.planned.covers(mac):        # NetMaster itself restarts its router, or has turned its Wi-Fi off
                self.wait[mac] = now + GONE_S
            if self.wait.get(mac, 0) > now:
                continue
            self.wait.pop(mac, None)
            away = now - (d.get("last_seen") or 0)
            if mac in self.gone:                # these days say nothing about how it normally is
                if away < JOIN_S:
                    self.gone.pop(mac)
                    self.back[mac] = now
                    changed = True
                elif away > FORGET_S:
                    self.gone.pop(mac)
                    self.days.pop(mac, None)
                    changed = True
                self._mark(mac, d)
                continue
            if not days_needed(d):              # a phone: nothing is kept about when it is home
                self.days.pop(mac, None)
                self._mark(mac, d)
                continue
            mine = self.days.setdefault(mac, {})
            if today not in mine:
                for day in sorted(mine)[:-(KEEP_DAYS + 2)]:    # some may be too short to count
                    del mine[day]
                mine[today] = [0, 0]
            mine[today][0] += away < JOIN_S
            mine[today][1] += 1
            self._mark(mac, d)
            if away >= JOIN_S and d.get("always") == "on" and not self._told_elsewhere(mac, d):
                missing.append((mac, d, away))
        if any(away >= GONE_S for _, _, away in missing):
            self._tell_gone(missing)
            changed = True
        if self.back and (not self.gone or now - min(self.back.values()) >= BACK_WAIT_S):
            self._tell_back()
        if changed or now - self._saved > SAVE_S:
            self._save()

    @staticmethod
    def _name(mac: str, d: dict) -> str:
        return d.get("name") or d.get("hostname") or d.get("vendor") or mac

    def _tell_gone(self, missing: list[tuple]) -> None:
        for mac, d, _ in missing:
            self.gone[mac] = d.get("last_seen") or 0
            self.back.pop(mac, None)
        if len(missing) == 1:
            mac, d, _ = missing[0]
            seen = time.strftime("%H:%M", time.localtime(d.get("last_seen") or 0))
            self.events.emit("presence", "warning", f"{self._name(mac, d)} is always online but has disappeared",
                             f"Last seen {seen}. Check that it has power and network.", mac, kind="always_online_gone", about="always")
        else:
            self.events.emit("presence", "warning", f"{len(missing)} devices that are always online have disappeared",
                             ", ".join(self._name(m, d) for m, d, _ in missing), kind="always_online_gone", about="always")

    def _tell_back(self) -> None:
        names = {m: self._name(m, self.inventory.devices[m]) for m in self.back if m in self.inventory.devices}
        self.back = {}
        if len(names) == 1:
            mac, name = next(iter(names.items()))
            self.events.emit("presence", "info", f"{name} is online again", "", mac, kind="always_online_back", about="always-back", back=True)
        elif names:
            self.events.emit("presence", "info", f"{len(names)} devices are online again", ", ".join(names.values()), kind="always_online_back", about="always-back", back=True)
