"""Notifications through Home Assistant: they reach the phones that have the Home Assistant app, without HTTPS or
certificates. Only when NetMaster runs as an app in Home Assistant.

What to notify about, muting and the limit per 10 minutes are decided in push.py, the same for every way out.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import urllib.error
import urllib.request

from . import host

log = logging.getLogger("netmaster.ha_notify")
URL = os.environ.get("NETMASTER_SUPERVISOR_URL", "http://supervisor")  # another address only in tests
META = "ha_notify"
PREFIX = "mobile_app_"
RETRY_S = (15, 60, 180)  # Home Assistant may be restarting


class Unavailable(Exception):
    """Home Assistant does not answer right now. Worth trying again."""


class HaNotify:
    def __init__(self, db):
        self.db = db
        self._token = os.environ.get("SUPERVISOR_TOKEN", "")
        self.available = host.HOME_ASSISTANT and bool(self._token)
        self._page: str | None = None
        try:
            p = json.loads(db.get_meta(META) or "{}")
        except ValueError:
            p = {}
        self.on: list[str] = [t for t in p.get("on") or [] if self._valid(t)]
        self.loud = bool(p.get("loud"))

    @staticmethod
    def _valid(target) -> bool:
        return isinstance(target, str) and bool(re.fullmatch(PREFIX + r"\w{1,120}", target))

    def set(self, on: list | None = None, loud: bool | None = None) -> None:
        if on is not None:
            if not isinstance(on, list) or not all(self._valid(t) for t in on):
                raise ValueError("Unknown phone")
            self.on = list(dict.fromkeys(on))
        if loud is not None:
            self.loud = bool(loud)
        self.db.set_meta(META, json.dumps({"on": self.on, "loud": self.loud}))

    def status(self) -> dict | None:
        return {"on": self.on, "loud": self.loud} if self.available else None

    # --- talking to Home Assistant (blocking) ---
    def _call(self, path: str, body: dict | None = None):
        req = urllib.request.Request(URL + path, data=None if body is None else json.dumps(body).encode(),
                                     headers={"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            if e.code in (502, 503, 504):
                raise Unavailable("Home Assistant is not answering") from e
            if e.code in (401, 403):
                raise RuntimeError("Home Assistant refused access. Restart the NetMaster app.") from e
            raise RuntimeError(f"Home Assistant could not send the notification ({e.code})") from e
        except OSError as e:
            raise Unavailable("Home Assistant is not answering") from e

    def phones(self) -> list[dict]:
        """Phones with the Home Assistant app, plus chosen ones that Home Assistant no longer has."""
        found = [s for d in self._call("/core/api/services") if d.get("domain") == "notify"
                 for s in d.get("services") or {} if self._valid(s)]
        return [{"id": s, "name": s[len(PREFIX):].replace("_", " ").strip().capitalize(), "missing": s not in found}
                for s in sorted({*found, *self.on})]

    def _open_path(self) -> str:
        """NetMaster's page inside Home Assistant, opened by a tap on the notification."""
        if self._page is None:
            try:
                info = self._call("/addons/self/info")["data"]
                self._page = f"/{info['slug']}" if info.get("ingress_panel") else f"/app/{info['slug']}"
            except Exception as e:
                log.info("Could not look up NetMaster's page in Home Assistant: %s", e)
                return "/"
        return self._page

    def _message(self, payload: dict, urgent: bool) -> dict:
        page = self._open_path()
        # No ttl: with the often recommended ttl 0, a phone that is offline just then never gets the alert.
        data = {"tag": payload.get("tag"), "group": "netmaster", "clickAction": page, "url": page,
                "channel": "NetMaster", "priority": "high"}
        if urgent and self.loud:
            data |= {"channel": "alarm_stream",                       # Android
                     "push": {"interruption-level": "critical",       # iPhone
                              "sound": {"name": "default", "critical": 1, "volume": 1.0}}}
        return {"title": payload["title"], "message": payload.get("body") or payload["title"], "data": data}

    async def send(self, target: str, payload: dict, urgent: bool = False, retry: bool = True) -> str | None:
        """Sends to one phone. Returns None when it went well, otherwise the reason."""
        for wait in (*(RETRY_S if retry else ()), None):
            try:
                msg = await asyncio.to_thread(self._message, payload, urgent)
                await asyncio.to_thread(self._call, f"/core/api/services/notify/{target}", msg)
                return None
            except Unavailable as e:
                if wait is None:
                    return str(e)
                await asyncio.sleep(wait)
            except Exception as e:
                return str(e)
