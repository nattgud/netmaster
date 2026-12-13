"""Vendor lookup from MAC address (Wireshark's manuf file, downloaded and cached in data/)."""
from __future__ import annotations

import logging
import time
import urllib.request
from array import array
from bisect import bisect_left
from pathlib import Path

log = logging.getLogger("netmaster.oui")
URL = "https://www.wireshark.org/download/automated/data/manuf"
MAX_AGE_S = 30 * 86400


def is_randomized(mac: str) -> bool:
    """Lokalt administrerad MAC = slumpad 'privat wifi-adress' (iOS/Android/Windows)."""
    return bool(int(mac[:2], 16) & 0x02)


class OuiDb:
    def __init__(self, path: Path):
        self.path = path
        # prefix length -> (sorted prefixes, index into _names for each). Much smaller than dicts of 60 000 entries.
        self._by_bits: dict[int, tuple[array, array]] = {}
        self._names: list[str] = []

    def ensure(self) -> None:
        """Downloads the file if it is missing or old. Runs in a thread; errors are ignored."""
        if not self._by_bits:
            self.load()
        fresh = self.path.exists() and time.time() - self.path.stat().st_mtime < MAX_AGE_S
        if not fresh:
            try:
                req = urllib.request.Request(URL, headers={"User-Agent": "NetMaster"})
                with urllib.request.urlopen(req, timeout=30) as r:
                    data = r.read()
                if len(data) > 100_000:
                    tmp = self.path.with_suffix(".tmp")
                    tmp.write_bytes(data)
                    tmp.replace(self.path)
                    log.info("Vendor list downloaded (%d kB)", len(data) // 1024)
                    self.load()
            except Exception as e:
                log.warning("Could not download vendor list: %s", e)

    def load(self) -> None:
        if not self.path.exists():
            return
        rows: dict[int, dict[int, int]] = {}
        names: dict[str, int] = {}
        with self.path.open(encoding="utf-8", errors="replace") as f:
            for line in f:
                if len(line) > 1 and line[0] != "#":
                    self._add(line.rstrip("\n"), rows, names)
        tables = {}
        for bits in sorted(rows, reverse=True):  # longest prefix first
            keys = sorted(rows[bits])
            tables[bits] = (array("Q", keys), array("L", (rows[bits][k] for k in keys)))
        self._by_bits, self._names = tables, list(names)
        log.info("Vendor list: %d entries", sum(len(k) for k, _ in tables.values()))

    @staticmethod
    def _add(line: str, rows: dict, names: dict) -> None:
        parts = line.split("\t")
        if len(parts) < 2:
            return
        prefix = parts[0].strip()
        name = (parts[2] if len(parts) > 2 and parts[2].strip() else parts[1]).strip()
        hexpart, _, bits = prefix.partition("/")
        bits_n = int(bits) if bits else 24
        h = hexpart.replace(":", "").replace("-", "").lower()
        try:
            val = int(h.ljust(12, "0")[:12], 16) >> (48 - bits_n)
        except ValueError:
            return
        rows.setdefault(bits_n, {})[val] = names.setdefault(name, len(names))

    def lookup(self, mac: str) -> str | None:
        if is_randomized(mac):
            return None
        v = int(mac.replace(":", ""), 16)
        for bits, (keys, idx) in self._by_bits.items():
            key = v >> (48 - bits)
            i = bisect_left(keys, key)
            if i < len(keys) and keys[i] == key and self._names[idx[i]]:
                return self._names[idx[i]]
        return None
