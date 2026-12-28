"""Recognises a device that has changed its MAC address.

Phones, tablets and laptops use private Wi-Fi addresses that may change. NetMaster then sees a new device, while the old
one is gone for good. This compares the two and finds the most likely match. It is only ever a question to the user: a
name is easy to fake, so nothing is approved by itself.
"""
from __future__ import annotations

from functools import lru_cache

NEW_S = 30 * 86400      # only ask about devices that appeared this recently
GONE_S = 60 * 86400     # and only compare with devices that were here this recently
OVERLAP_S = 900         # address tables remember a device for a while after it has left
GENERIC = {"iphone", "ipad", "ipod", "ipodtouch", "watch", "applewatch", "android", "phone", "mobile", "macbook",
           "macbookair", "macbookpro", "imac", "macmini", "mac", "galaxy", "samsung", "pixel", "xiaomi", "redmi",
           "huawei", "honor", "oneplus", "windows", "laptop", "desktop", "tablet", "unknown", "localhost"}


@lru_cache(maxsize=1024)
def _norm(name: str | None) -> str:
    """"Annas-iPhone.lan" and "Annas iPhone" are the same name."""
    return "".join(c for c in (name or "").split(".")[0].casefold() if c.isalnum())


def _names(d: dict, own: bool = False) -> set[str]:
    return {_norm(d.get(k)) for k in (("hostname", "suggest", "name") if own else ("hostname", "suggest"))} - {""}


def _compare(new: dict, old: dict) -> tuple[int, list[str]] | None:
    """(points, reasons), or None when they can't be the same device."""
    gap = max(0.0, (new.get("first_seen") or 0) - (old.get("last_seen") or 0))
    mine, theirs = _names(new), _names(old)
    same = (mine & _names(old, own=True)) - GENERIC
    alike = any(a in b or b in a for a in mine for b in theirs)
    if mine and theirs and not same and not alike:
        return None  # they call themselves different things
    if not old.get("randomized") and not same:
        return None  # a fixed address does not change unless somebody turns private addresses on
    points, why = 0, []
    if same or alike:
        points += 4 if same else 1
        why.append("name" if same else "kind")
    if gap <= 86400:
        points += 2 if gap <= 3600 else 1
        why.append("time")
    if new.get("ip") and new["ip"] == old.get("ip"):
        points += 1
        why.append("ip")
    return points, why


def candidates(new: dict, devices, now: float, offline_s: float) -> list[dict]:
    """Known devices that left no later than the new one appeared, and are not here now."""
    first = new.get("first_seen") or now
    return [o for o in devices if o["mac"] != new["mac"] and o.get("trusted")
            and now - (o.get("last_seen") or 0) >= offline_s
            and (o.get("last_seen") or 0) <= first + OVERLAP_S]


def guess(new: dict, devices, now: float, offline_s: float, rejected=(), sure: bool = False) -> dict | None:
    """The most likely earlier address: {"mac", "why"}, or None. sure: only when they share an unusual name."""
    if not new.get("randomized") or new.get("name") or now - (new.get("first_seen") or now) > NEW_S:
        return None
    found = []
    for o in candidates(new, devices, now, offline_s):
        if o["mac"] in rejected or (new.get("first_seen") or now) - (o.get("last_seen") or 0) > GONE_S:
            continue
        r = _compare(new, o)
        if r and r[0]:
            found.append((r[0], o.get("last_seen") or 0, o["mac"], r[1]))
    if not found:
        return None
    points, _, mac, why = max(found)
    if sure:
        return {"mac": mac, "why": why} if "name" in why else None
    return {"mac": mac, "why": why} if points + (len(found) == 1) >= 3 else None
