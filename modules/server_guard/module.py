"""Server guard: fetches alerts from the Vakt program on a server on the internet.

NetMaster asks the server (a request that waits until there is something to tell), so nothing at home is opened
and the server never holds a key to the home. The key is made here; the server only gets its SHA-256.

GET  <url>/hamta?efter=N   -> {"ok": bool, "larm": [{"id", "typ", "allvar", "titel", "vad", "nar", "adress", "plats",
                              "rad", "knapp"}], "nr": the highest id so far, "godkanda": {address: until}}   Alerts up to N are then forgotten.
POST <url>/godkann {"id": N}      approves the address in alert N for 30 days
POST <url>/ta_bort {"adress": A}  takes an approval back
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import secrets
import time

from netmaster.sdk import HttpSession, ModuleBase

PREFIX, ACTION = "Servern: ", "NM_SERVER_OK_"
WAIT_S = 25            # how long the server may hold a request
DOWN_S = 45            # the web server answers but Vakt does not: longer than a normal restart
KEEP = 20              # alerts kept for the panel
DAY = 86400
SUPERVISOR = os.environ.get("NETMASTER_SUPERVISOR_URL", "http://supervisor")  # another address only in tests


class Stopped(Exception):
    """The server answers, but Vakt does not run or has stopped working."""


class Refused(Exception):
    """The server does not know our key."""


class Module(ModuleBase):
    def __init__(self, ctx, settings, meta):
        super().__init__(ctx, settings, meta)
        self.url = str(settings.get("url") or "").strip().rstrip("/")
        self.key = self._key()
        self.api = HttpSession(self.url, headers={"Authorization": "Bearer " + self.key}, timeout=WAIT_S + 15)
        self.path = ctx.data_dir / "state.json"
        try:
            self.st = json.loads(self.path.read_text("utf-8"))
        except (OSError, ValueError):
            self.st = {}
        for k, v in {"after": 0, "heard": 0, "down": "", "alerts": [], "codes": {}, "approved": {}}.items():
            self.st.setdefault(k, v)
        self.started = time.time()
        self.bad_since: float | None = None
        self.home_down = 0.0       # when the internet at home was last seen down
        self.phone_error = ""
        self.panel_rev = 1

    # ---------- small things ----------
    def _key(self) -> str:
        f = self.ctx.data_dir / "key"
        try:
            if k := f.read_text("ascii").strip():
                return k
        except OSError:
            pass
        k = secrets.token_urlsafe(48)
        with os.fdopen(os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as h:
            h.write(k)
        return k

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(self.key.encode()).hexdigest()

    def save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.st, ensure_ascii=False), "utf-8")
        tmp.replace(self.path)

    def _ask(self, method: str, path: str, body: dict | None = None):
        if not self.url.startswith(("https://", "http://127.0.0.1:")):
            raise ValueError("The address must start with https://")
        r = self.api.request(method, path, json=body)
        if r.status in (502, 503, 504):
            raise Stopped("Vakt does not answer on the server")
        if r.status == 403:
            raise Refused("The server does not know this NetMaster. Give it the fingerprint below.")
        if r.status == 404:
            raise ValueError("Vakt was not found at this address. It should end with /vakt")
        return r.check().json()

    def home_online(self) -> bool:
        """Whether the internet at home works. If not, silence says nothing about the server."""
        try:
            st = self.ctx.status()
            return not any((st.get(k) or {}).get("state") == "down" for k in ("wan", "lan", "uplink"))
        except Exception:
            return True

    # ---------- alerts ----------
    def alert(self, title: str, detail: str, severity: str, source: str) -> None:
        """Raises the event. NetMaster sends the notification."""
        q = self.events
        while not q.empty():
            q.get_nowait()
        self.ctx.emit("system" if source == "server:self" else "security", severity, PREFIX + title, detail, source, kind="server_guard")
        self.panel_rev += 1

    async def raised(self, source: str) -> dict | None:
        """The event that was just raised, with its id."""
        try:
            async with asyncio.timeout(5):
                while True:
                    ev = await self.events.get()
                    if ev.get("source") == source:
                        return ev
        except TimeoutError:
            return None

    @staticmethod
    def text(a: dict) -> str:
        where = f"\nAdress: {a['adress']} ({a.get('plats') or 'okänd plats'})" if a.get("adress") else ""
        do = f"\nGör så här: {a['rad']}" if a.get("rad") else ""
        return f"{a.get('vad', '')}\n{a.get('nar', '')}{where}{do}"

    async def receive(self, a: dict) -> None:
        a = {k: (v if isinstance(v, (int, bool)) else str(v)[:700]) for k, v in a.items()}
        source = f"server:{a['id']}"
        severity = "critical" if a.get("allvar") == "hog" else "notice"
        self.st["alerts"] = ([a] + self.st["alerts"])[:KEEP]
        self.alert("Senaste dygnet" if a.get("typ") == "sammanfattning" else a.get("titel", "Larm"), self.text(a), severity, source)
        ev = await self.raised(source)
        if a.get("knapp") and ev:
            self.spawn(self.add_button(a, ev))

    def spawn(self, coro) -> None:
        t = asyncio.create_task(coro)
        self.tasks.add(t)
        t.add_done_callback(self.tasks.discard)

    async def add_button(self, a: dict, ev: dict) -> None:
        """NetMaster has just sent the notification. The same one is sent again, quietly, with the button on it."""
        try:
            from netmaster.ha_notify import HaNotify
            from netmaster.push import Push
            ha = HaNotify(self.ctx.db)
            if not ha.available or not ha.on or not await asyncio.to_thread(Push(self.ctx.cfg, self.ctx.db).wanted, ev):
                return
            code = secrets.token_hex(16)
            now = time.time()
            self.st["codes"] = {c: v for c, v in self.st["codes"].items() if v[1] > now} | {code: [a["id"], now + DAY]}
            self.save()
            msg = await asyncio.to_thread(ha._message, {"title": ev["title"], "body": ev["detail"], "tag": f"nm-{ev['id']}"},
                                          ev["severity"] == "critical")
            msg["data"] |= {"alert_once": True, "actions": [{"action": ACTION + code, "title": "Det var jag"}]}
            await asyncio.sleep(4)
            for phone in ha.on:
                await asyncio.to_thread(ha._call, f"/core/api/services/notify/{phone}", msg)
        except Exception as e:
            self.ctx.log.warning("The button could not be added: %s", e)

    # ---------- "It was me" ----------
    async def approve(self, alert_id: int) -> None:
        await self.ctx.to_thread(self._ask, "POST", "/godkann", {"id": alert_id})
        for a in self.st["alerts"]:
            if a["id"] == alert_id:
                a["knapp"] = False
        self.save()
        self.panel_rev += 1

    async def pressed(self, action: str) -> None:
        hit = self.st["codes"].pop(action[len(ACTION):], None)
        try:
            if not hit or hit[1] < time.time():
                raise ValueError("Knappen är för gammal eller redan använd.")
            await self.approve(int(hit[0]))
        except Exception as e:
            self.alert("Adressen godkändes inte", f"{e}\nDu kan godkänna den i NetMaster i stället.", "warning", "server:self")

    async def listen(self) -> None:
        """Hears button presses on the phones, through Home Assistant."""
        token = os.environ.get("SUPERVISOR_TOKEN")
        if not token:
            return
        import websockets
        while True:
            try:
                async with websockets.connect(SUPERVISOR.replace("http", "ws", 1) + "/core/websocket", ping_interval=30) as ws:
                    await ws.recv()
                    await ws.send(json.dumps({"type": "auth", "access_token": token}))
                    if json.loads(await ws.recv()).get("type") != "auth_ok":
                        raise RuntimeError("Home Assistant refused access")
                    await ws.send(json.dumps({"id": 1, "type": "subscribe_events", "event_type": "mobile_app_notification_action"}))
                    if not json.loads(await ws.recv()).get("success"):
                        raise RuntimeError("Home Assistant refused the subscription")
                    self.phone_error = ""
                    async for raw in ws:
                        action = str((((json.loads(raw).get("event") or {}).get("data")) or {}).get("action") or "")
                        if action.startswith(ACTION):
                            await self.pressed(action)
            except asyncio.CancelledError:
                raise
            except Exception as e:
                self.phone_error = f"{type(e).__name__}: {e}"[:150]
            await asyncio.sleep(20)

    # ---------- running ----------
    async def run(self) -> None:
        self.events = self.ctx.subscribe_events()
        self.tasks: set[asyncio.Task] = set()
        if not self.url:
            self.last_error = "Set the address of Vakt in the module settings"
            return
        self.spawn(self.listen())
        try:
            while True:
                pause = 1.0
                try:
                    d = await self.ctx.to_thread(self._ask, "GET", f"/hamta?efter={int(self.st['after'])}")
                    await self.heard(d)
                except (Stopped, Refused) as e:
                    self.error(str(e))
                    self.trouble(DOWN_S, isinstance(e, Refused))
                    pause = 5
                except Exception as e:
                    self.error(str(e) if type(e) is ValueError else e)   # our own texts, whole, so they are translated
                    self.silent()
                    pause = 15
                await self.ctx.sleep(pause)
        finally:
            for t in list(self.tasks):
                t.cancel()

    async def heard(self, d: dict) -> None:
        if int(d.get("nr", self.st["after"])) < self.st["after"]:   # numbers start over: Vakt has lost its memory
            self.st["after"] = 0
            self.st["codes"] = {}      # the old numbers will soon mean other alerts: an old button must not approve those
            for a in self.st["alerts"]:
                a["knapp"] = False
            self.save()
            self.alert("Övervakningens minne är borta", "Servern har glömt sina tidigare larm och godkända adresser."
                       "\nGör så här: var det inte du kan någon ha rört övervakningen. Kontrollera servern.", "critical", "server:self")
            return
        for a in sorted(d.get("larm") or [], key=lambda x: x["id"]):
            if a["id"] > self.st["after"]:
                await self.receive(a)
                self.st["after"] = a["id"]
                self.save()
        if d.get("godkanda") != self.st["approved"]:
            self.st["approved"] = d.get("godkanda") or {}
            self.panel_rev += 1
        if not d.get("ok"):
            raise Stopped("Part of Vakt has stopped working on the server")
        self.bad_since = None
        if self.st["down"]:
            self.st["down"] = ""
            self.alert("Servern hörs igen", "Övervakningen svarar som den ska.", "notice", "server:self")
        self.st["heard"] = time.time()
        self.save()
        self.ok()

    def trouble(self, after_s: float, refused: bool) -> None:
        """The server answers but Vakt does not: somebody may have turned it off."""
        self.bad_since = self.bad_since or time.time()
        if self.st["down"] == "stopped" or not self.st["heard"] or time.time() - self.bad_since < after_s:
            return
        self.st["down"] = "stopped"
        self.save()
        self.alert("Övervakningen är stoppad", ("Servern känner inte längre igen NetMaster." if refused else "Servern svarar, men övervakningen gör det inte.")
                   + "\nGör så här: var det inte du kan någon vara inne på servern. Kontrollera den direkt.", "critical", "server:self")

    def silent(self) -> None:
        limit = max(2.0, float(self.settings.get("silent_min") or 15)) * 60
        now = time.time()
        if not self.home_online():
            self.home_down = now
        # an outage at home does not count, and the server gets a moment to answer after it
        if (self.st["down"] or not self.st["heard"] or now - self.st["heard"] < limit
                or now - max(self.started, self.home_down) < min(limit, 300)):
            return
        self.st["down"] = "silent"
        self.save()
        self.alert("Servern har tystnat", f"Ingen kontakt på {int((now - self.st['heard']) / 60)} minuter."
                   "\nGör så här: den kan vara nere, men någon kan också ha stängt av övervakningen. Kontrollera den hos webbhotellet.",
                   "critical", "server:self")

    # ---------- what the user sees ----------
    async def action(self, action_id: str, value: str | None = None) -> str:
        if action_id == "test":
            self.alert("Provlarm", "Så här låter ett allvarligt larm. Inget har hänt.", "critical", "server:self")
            return "Sent. Check your phone."
        if action_id == "approve":
            await self.approve(int(value or 0))
            return "Approved for 30 days."
        if action_id == "revoke":
            await self.ctx.to_thread(self._ask, "POST", "/ta_bort", {"adress": str(value or "")})
            self.st["approved"].pop(str(value), None)
            self.panel_rev += 1
            return "Removed. The next login from there gives an alert."
        raise ValueError("This module has no such action")

    def status(self) -> dict:
        rows = [{"label": "Fingerprint for the server", "value": self.fingerprint}]
        if self.st["heard"]:
            good = not self.st["down"] and not self.bad_since
            rows.insert(0, {"label": "Last contact", "value": time.strftime("%Y-%m-%d %H:%M", time.localtime(self.st["heard"])),
                            "state": "up" if good else "down"})
        if self.phone_error:
            rows.append({"label": "Button on the phone", "value": self.phone_error, "state": "degraded"})
        return {"rows": rows}

    def panel(self) -> dict:
        alerts = [{"label": a.get("titel", ""), "value": a.get("nar", ""), "state": "down" if a.get("allvar") == "hog" else "",
                   "detail": self.text(a), "actions": [{"id": "approve", "label": "It was me", "value": str(a["id"])}] if a.get("knapp") else []}
                  for a in self.st["alerts"]]
        ok = [{"label": k, "value": time.strftime("%Y-%m-%d", time.localtime(v)),
               "actions": [{"id": "revoke", "label": "Remove", "value": k}]} for k, v in sorted(self.st["approved"].items())]
        return {"title": "Server guard", "subtitle": "" if alerts else "No alerts yet", "rows": [],
                "sections": [{"id": "alerts", "title": "Latest alerts", "badge": len(alerts), "open": bool(alerts), "rows": alerts},
                             {"id": "approved", "title": "Approved addresses", "badge": len(ok), "open": False, "rows": ok}]}
