"""StatusGator: shows whether the cloud services you depend on (GitHub, Microsoft 365, Spotify ...) have an outage.

Works with StatusGator's free plan: its API is included (15 requests a minute, 3 monitors). The module only
reads: one request per board every few minutes, and the list of boards about once an hour.
"""
from __future__ import annotations

import asyncio
import json
import time
import urllib.parse

from netmaster.sdk import HttpSession, ModuleBase

API = "https://statusgator.com/api/v3"
BOARDS_EVERY_S = 3600
MAX_BOARDS = 5
# StatusGator's status -> (NetMaster's state, text shown to the user)
STATES = {"up": ("up", "Working"), "warn": ("degraded", "Problems"), "down": ("down", "Outage"),
          "maintenance": ("degraded", "Maintenance")}
ORDER = {"down": 0, "warn": 1, "maintenance": 2, "up": 4}


class RateLimited(Exception):
    def __init__(self, wait: float):
        super().__init__("StatusGator asks NetMaster to wait. Check less often, or stop other programs that use the same account.")
        self.wait = wait


class Module(ModuleBase):
    def __init__(self, ctx, settings, meta):
        super().__init__(ctx, settings, meta)
        self.monitors: list[dict] = []
        self._boards: list[str] = []
        self._boards_ts = 0.0
        self._lock = asyncio.Lock()
        self._state_file = ctx.data_dir / "state.json"
        try:
            self._last = dict(json.loads(self._state_file.read_text("utf-8")))   # monitor id -> status already told
        except (OSError, ValueError, TypeError):
            self._last = {}

    # ---------- StatusGator (blocking) ----------
    def _get(self, path: str) -> list[dict]:
        token = (self.settings.get("token") or "").strip().removeprefix("Bearer ").strip()
        r = HttpSession(API, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"}).get(path)
        if r.status == 429:
            try:
                wait = float({k.lower(): v for k, v in r.headers.items()}.get("retry-after", 60))
            except ValueError:
                wait = 60
            raise RateLimited(min(max(wait, 30), 3600))
        if r.status in (401, 403):
            raise RuntimeError("StatusGator refused the API token")
        if r.status >= 500:
            raise RuntimeError("StatusGator is not answering")
        data = (r.check().json() or {}).get("data")
        if not isinstance(data, list):
            raise RuntimeError("StatusGator sent an answer NetMaster does not understand")
        return [x for x in data if isinstance(x, dict) and x.get("id")]

    def fetch(self) -> list[dict]:
        if not self._boards or time.time() - self._boards_ts > BOARDS_EVERY_S:
            self._boards = [str(b["id"]) for b in self._get("/boards?per_page=100")][:MAX_BOARDS]
            self._boards_ts = time.time()
        found: dict[str, dict] = {}
        try:
            for b in self._boards:
                for m in self._get(f"/boards/{urllib.parse.quote(b, safe='')}/monitors"):
                    if m.get("paused_at"):
                        continue
                    status = m.get("overridden_status") or m.get("filtered_status") or m.get("unfiltered_status")
                    text = m.get("overridden_message") or m.get("last_message") or ""
                    found[str(m["id"])] = {
                        "id": str(m["id"]), "name": " ".join(str(m.get("display_name") or "?").split())[:60],
                        "status": status if status in STATES else "unknown",
                        "message": " ".join(str(text).split())[:200],
                        "early": bool(m.get("early_warning_signal")),
                        "url": (m.get("service") or {}).get("public_url") or ""}
        except RateLimited:
            raise
        except Exception:
            self._boards = []   # a board may have been removed: read the list again next time
            raise
        return sorted(found.values(), key=lambda m: (ORDER.get(m["status"], 3), m["name"].lower()))

    # ---------- checking ----------
    async def check(self) -> None:
        async with self._lock:   # the button and the timer never ask at the same time
            self.monitors = await self.ctx.to_thread(self.fetch)
            self._alert()
            self.ok()

    def _alert(self) -> None:
        now = {}
        for m in self.monitors:
            old, new = self._last.get(m["id"], "up"), m["status"]
            if new == "unknown":
                now[m["id"]] = old
                continue
            now[m["id"]] = new
            if new == old:
                continue
            sev, title = {"down": ("warning", f"StatusGator: {m['name']} has an outage"),
                          "warn": ("warning", f"StatusGator: {m['name']} has problems"),
                          "maintenance": ("info", f"StatusGator: {m['name']} is under maintenance"),
                          "up": ("info", f"StatusGator: {m['name']} works again")}[new]
            detail = " ".join(x for x in (m["message"] if new != "up" else "", m["url"]) if x)
            self.ctx.emit("disruption", sev, title, detail, m["id"], kind=f"cloud_service_{new}")
        if now != self._last:
            self._last = now
            try:
                self._state_file.write_text(json.dumps(now), "utf-8")
            except OSError:
                pass

    async def run(self) -> None:
        while True:
            try:
                wait = max(2.0, float(self.settings.get("interval_min") or 5)) * 60
            except ValueError:
                wait = 300.0
            if not (self.settings.get("token") or "").strip():
                self.last_error = "Add your StatusGator API token in the module settings"
            else:
                try:
                    await self.check()
                except RateLimited as e:
                    self.error(str(e))
                    wait = max(wait, e.wait)
                except Exception as e:
                    self.error(str(e) if type(e) is RuntimeError else "StatusGator could not be reached")
            await self.ctx.sleep(wait)

    async def action(self, action_id: str, value: str | None = None) -> str:
        if action_id != "check":
            raise ValueError("This module has no such action")
        if not (self.settings.get("token") or "").strip():
            raise RuntimeError("Add your StatusGator API token in the module settings")
        await self.check()
        if not self.monitors:
            return "Connected, but there are no monitors in StatusGator yet."
        return f"Connected. {len(self.monitors)} monitored by StatusGator."

    # ---------- UI ----------
    def status(self) -> dict:
        # Without fresh answers (our own internet is down, for example) the last known status says nothing.
        stale = bool(self.last_error)
        rows, services = [], []
        for m in self.monitors:
            state, value = STATES.get(m["status"], ("degraded", "Unknown"))
            if m["early"] and m["status"] == "up":
                state, value = "degraded", "Possible outage"
            if stale:
                state, value = "degraded", "Unknown"
            msg = m["message"].replace(" · ", ", ") if state != "up" and not stale else ""
            rows.append({"label": m["name"], "value": " · ".join(x for x in (value, msg) if x), "state": state})
            if not stale:
                services.append({"name": m["name"], "url": m["url"], "state": state, "value": value,
                                 "detail": " · ".join(x for x in ("StatusGator", msg) if x),
                                 "since": None, "ms": None, "error": None})
        return {"rows": rows[:50], "services": services[:10]}
