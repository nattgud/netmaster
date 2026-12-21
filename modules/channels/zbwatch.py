"""Finds faults a Zigbee device does not tell about itself. Only arithmetic: nothing here talks to Home Assistant.

ValueWatch   a sensor value that stands still although the device still sends (or although it usually changes often).
             Each value is measured against its own rhythm, so a room that is simply calm does not count.
StickSignals what the stick itself says: resets, failed deliveries, lost routes, and its counters.
"""
from __future__ import annotations

import collections
import re

# only values that in practice never stand still: they are measured in hundredths and drift all the time.
# Not light (0 all night), power (0 when off) or battery (the same for weeks).
MOVING = {"temperature": "temperature", "humidity": "humidity", "atmospheric_pressure": "air pressure",
          "pressure": "air pressure", "carbon_dioxide": "carbon dioxide"}
BLANK = (22.0, 80.0)   # °C and % that a TH01/SNZB-02 sends when it restarts or gets nothing from its measuring part
MIN_GAPS = 12          # changes needed before a value has a rhythm
FLOOR, CEIL = 3 * 3600, 24 * 3600   # s: never call a value stuck sooner while the device sends, nor wait longer
AGAIN_ONE = 2 * 3600   # s: the same, for a value that was stuck in the last days
SILENT = 3600          # s: never call a device that sends nothing at all silent sooner
AGAIN_S = 3 * 86400


def number(v) -> float | None:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if f == f and abs(f) != float("inf") else None


class ValueWatch:
    def __init__(self, was: dict | None = None, stuck: dict | None = None):
        self.fine: set[str] = set()    # values seen with decimals: only there does an exact 22 or 80 mean anything
        self.t: dict[str, dict] = {}   # entity_id → {"v", "ts" last change, "down" s of it without ZHA,
        # "back" when ZHA last came back, "off" since when it is away, "gaps" between changes}
        self.was = {k: float(v) for k, v in (was or {}).items()}  # entity_id → when it was last found stuck
        # found stuck, and stays so until the value really changes, also over a restart: entity_id → {"since", "v", "alive"}
        self.stuck: dict[str, dict] = {k: dict(v) for k, v in (stuck or {}).items()}

    def feed(self, eid: str, value, ts: float, now: float | None = None) -> bool:
        """A state from Home Assistant, changed at ts and received now. True when the value really changed. The same
        value again (a restart restores it) is not a sign of life; time without Home Assistant or ZHA is not silence."""
        v = number(value)
        e = self.t.get(eid)
        if v is None:
            if e and e["off"] is None:
                e["off"] = ts
            return False
        if v % 1:
            self.fine.add(eid)
        if e is None:
            self.t[eid] = {"v": v, "ts": ts, "down": 0.0, "back": ts, "off": None, "gaps": collections.deque(maxlen=60)}
            st = self.stuck.get(eid)
            if st and st.get("v") == v:
                self.t[eid]["ts"] = min(ts, st["since"])
            else:
                self.stuck.pop(eid, None)
            return False
        if e["off"] is not None:
            at = max(ts, now or ts)
            e["down"] += max(0.0, at - e["off"])
            e["off"], e["back"] = None, at
        if ts <= e["ts"]:
            return False
        if v == e["v"]:
            e["back"] = max(e["back"], ts)
            return False
        gap = ts - e["ts"] - e["down"]
        u = self.rhythm(eid)
        if u and gap >= max(FLOOR, 8 * u):
            self.was[eid] = ts  # it stood still before NetMaster looked: be quicker next time
        elif not e["down"]:  # a gap across a restart says nothing about the sensor
            e["gaps"].append(gap)
        e["v"], e["ts"], e["down"] = v, ts, 0.0
        self.stuck.pop(eid, None)
        return True

    def away(self, ts: float):
        """The connection to Home Assistant is gone: time does not count until a value comes again."""
        for e in self.t.values():
            if e["off"] is None:
                e["off"] = ts

    def history(self, eid: str, rows: list[tuple[float, object]]):
        """Earlier states, oldest first. A fault already found is not forgotten because of what came before it."""
        st = self.stuck.get(eid)
        for ts, v in rows:
            self.feed(eid, v, ts)
        if st and not any(ts > st["since"] + 60 and number(v) not in (None, st["v"]) for ts, v in rows):
            self.stuck[eid] = st

    def set_up_again(self, eids, now: float):
        """Its reporting was just set up again: give it a new chance before it is judged."""
        for eid in eids:
            self.stuck.pop(eid, None)
            if eid in self.t:
                self.t[eid]["down"] = now - self.t[eid]["ts"]

    def rhythm(self, eid: str) -> float | None:
        """How long this value usually stands still (the slow quarter of its changes), or None when not known yet."""
        g = sorted((self.t.get(eid) or {}).get("gaps") or [])
        return g[(len(g) * 3) // 4] if len(g) >= MIN_GAPS else None

    def longest(self, eid: str) -> float:
        """How long it may stand still without anything being wrong (nearly the longest of its gaps)."""
        g = sorted((self.t.get(eid) or {}).get("gaps") or [])
        return g[(len(g) * 19) // 20] if g else 0

    def check(self, eids: list[str], seen: float | None, now: float) -> dict[str, dict]:
        """The values of one device that stand still: {entity_id: {"since", "usual", "alive"}}. alive: the device
        itself was heard after the value stopped, so the radio works and only the value is stuck."""
        out = {}
        usual = {e: self.rhythm(e) for e in eids}
        for eid in eids:
            e = self.t.get(eid)
            if not e or e["off"] is not None:
                continue
            if self.stuck.get(eid, {}).get("alive"):
                out[eid] = self.stuck[eid]
                continue
            u = usual[eid]
            if u is None:  # frozen since before NetMaster looked: judge it by the device's other values
                other = [x for x in eids if x != eid and usual[x]]
                if not other or e["gaps"]:
                    continue
                u = max(usual[x] for x in other) * 3
            again = now - self.was.get(eid, 0) < AGAIN_S
            heard = max([seen or 0] + [self.t[x]["ts"] for x in eids if x != eid and x in self.t])
            alive = heard >= e["ts"] + min(3600, 2 * u)
            if alive:  # one value may be calm for a while: give it longer
                limit = max(AGAIN_ONE, 6 * u) if again else max(FLOOR, 8 * u)
            else:      # the whole device is silent, which it never is for long
                limit = max(SILENT, 4 * u, 0 if again else 3 * self.longest(eid))
            if now - e["ts"] - e["down"] < min(CEIL, limit) or now - e["back"] < min(3600, 2 * u):
                continue
            out[eid] = {"since": e["ts"], "usual": u, "v": e["v"], "again": again, "alive": alive}
            if out[eid]["alive"]:
                self.stuck[eid] = out[eid]
                self.was[eid] = now
        return out


# ---------- the stick ----------
RESET = {  # the stick's own reset and error codes (Silicon Labs NCP), in plain words
    "ERROR_EXCEEDED_MAXIMUM_ACK_TIMEOUT_COUNT": "the stick stopped answering on the USB link",
    "RESET_WATCHDOG": "the stick hung and restarted itself",
    "RESET_ASSERT": "the stick's firmware crashed and restarted",
    "RESET_POWER_ON": "the stick lost power and started again",
    "RESET_EXTERNAL": "the stick was reset from outside",
    "RESET_BOOTLOADER": "the stick restarted in its update mode",
    "RESET_SOFTWARE": "the stick was restarted by software",
    "RESET_UNKNOWN_REASON": "the stick restarted without saying why",
    "ERROR_UNKNOWN_EM3XX_ERROR": "the stick reported an unknown internal error",
}
RESET_RX = re.compile("|".join(sorted(RESET, key=len, reverse=True)))
LOST_RX = re.compile(r"Connection to the radio (?:was|has been) lost|NcpFailure|ConnectionLost", re.I)
COUNT_RX = re.compile(r"\b([A-Za-z][A-Za-z0-9_]+) = (\d+)")
TARGET_RX = re.compile(r"'target': 0x([0-9a-f]{4})", re.I)
DEST_RX = re.compile(r"'indexOrDestination': (\d+)")

USB, FULL, HUNG, TWICE = ("errors on the USB link to the stick", "the stick ran out of packet memory",
                          "the stick had to be restarted because it did not answer", "two devices used the same address")
# counters that only grow when something is wrong in the stick itself: (how many in a day are worth telling, what it is)
FAULTS = {"ASH_OVERFLOW_ERROR": (5, USB), "ASH_FRAMING_ERROR": (5, USB), "ASH_OVERRUN_ERROR": (5, USB),
          "ALLOCATE_PACKET_BUFFER_FAILURE": (3, FULL), "WATCHDOG_RESET_REQUESTS": (1, HUNG), "NWK_CONFLICTS": (1, TWICE)}
# the counters worth having live in Home Assistant (ZHA has them all as sensors, turned off from the start)
LIVE = tuple(FAULTS) + ("MAC_TX_UNICAST_FAILED", "APS_DATA_TX_UNICAST_FAILED", "PHY_CCA_FAIL_COUNT", "CHILD_REMOVED")


def reset_text(text: str) -> str:
    """The stick's reset code in a log text, in plain words, or ''."""
    m = RESET_RX.search(text or "")
    return RESET[m.group(0)] if m else ("ZHA lost contact with the stick" if LOST_RX.search(text or "") else "")


def stick_line(text: str) -> tuple[str, dict] | None:
    """One detailed line from the stick's library: ("counters", {...}), ("undelivered"|"noroute"|"asleep", {"nwk"}),
    ("reset", {"text"}) or ("down", {}); None for everything else."""
    if "ezsp_counters: [" in text:
        return "counters", {k.upper(): int(v) for k, v in COUNT_RX.findall(text)}
    if not text.startswith("Received command "):
        r = reset_text(text) if "reset" in text.lower() or "lost" in text else ""
        return ("reset", {"text": r}) if r and not text.startswith("Received reset") else None
    if "messageSentHandler" in text:
        if re.search(r"'status': <\w+\.(?!SUCCESS|OK)", text):
            m = DEST_RX.search(text)
            if m and "OUTGOING_DIRECT" in text:
                return "undelivered", {"nwk": int(m.group(1))}
        return None
    if "incomingNetworkStatusHandler" in text or "incomingRouteErrorHandler" in text:
        m = TARGET_RX.search(text)
        if not m:
            return None
        return "asleep" if "INDIRECT_TIMEOUT" in text else "noroute", {"nwk": int(m.group(1), 16)}
    if "stackStatusHandler" in text and "NETWORK_DOWN" in text:
        return "down", {}
    return None


class Counters:
    """The stick's counters over time, from any source. They start over when the stick restarts."""

    def __init__(self):
        self.now: dict[str, int] = {}
        self.ts = 0.0
        self.steps: dict[str, collections.deque] = {}  # name → (ts, how many more)

    def feed(self, vals: dict, ts: float):
        for k, v in vals.items():
            old = self.now.get(k)
            if old is not None and v != old:
                more = v - old if v > old else v
                if more and k in FAULTS:
                    self.steps.setdefault(k, collections.deque(maxlen=400)).append((ts, more))
            self.now[k] = v
        self.ts = ts

    def day(self, name: str, now: float) -> int:
        return sum(n for t, n in self.steps.get(name, ()) if now - t < 86400)

    def faults(self, now: float) -> dict[str, int]:
        """{what is wrong: how many times in the last day}"""
        out: dict[str, int] = {}
        for k, (lim, text) in FAULTS.items():
            n = self.day(k, now)
            if n >= lim:
                out[text] = out.get(text, 0) + n
        return out


def counter_of(name: str) -> str:
    """The counter a sensor of the coordinator shows, from its entity id or unique id, or ''."""
    e = "_" + str(name).upper()
    return next((n for n in LIVE if e.endswith("_" + n)), "")
