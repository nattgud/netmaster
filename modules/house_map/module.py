"""How a phone is heard in each room, by the ESPresense receivers. The first part of a map of the home.

The user starts tracking and presses the room they walk into. What the receivers hear in the minute after a press
belongs to that room; after that we no longer know where the phone is, so the readings are kept without a room.
Every reading is kept in track.jsonl, since a phone that moves is what a map can be worked out from.

Only reads: it subscribes to the chosen phone through Home Assistant's websocket (mqtt/subscribe), and only while
tracking, so it costs nothing the rest of the time.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import statistics
import time

from netmaster.sdk import ModuleBase

SUPERVISOR = os.environ.get("NETMASTER_SUPERVISOR_URL", "http://supervisor")  # another address only in tests
SHARED = re.compile(r"(sd|ad|md|apple|msft|exp|smarttag|node):")   # several devices share it, or it is a receiver
STEP_S = 5
SKIP_S = 5             # just after a press the receivers may still remember the last room
VISIT_S = 60           # how long a press counts
ENOUGH = 2             # visits to a room before it can be tested
SESSION_S = 4 * 3600
LOOK_S = 20
FLOOR_DB = -100        # a receiver that does not hear the phone
KEEP_VISITS = 400
FILE_MAX = 3_000_000


def far(a: dict, b: dict) -> float:
    """How differently two places are heard (dB, mean over the receivers that hear either)."""
    keys = a.keys() | b.keys()
    return sum(abs(a.get(k, FLOOR_DB) - b.get(k, FLOOR_DB)) for k in keys) / len(keys) if keys else 99.0


def middle(samples: list[dict]) -> dict:
    """The typical level per receiver; a receiver counts when it heard at least half of the samples."""
    out = {}
    for k in {k for s in samples for k in s}:
        v = [s.get(k, FLOOR_DB) for s in samples]
        m = statistics.median(v)
        if m > FLOOR_DB:
            out[k] = round(m, 1)
    return out


def nearest(rx: dict, visits: list[dict], skip: int = -1) -> str:
    """The room whose visits sound most like rx."""
    rooms: dict[str, list] = {}
    for i, v in enumerate(visits):
        if i != skip and v["rx"]:
            rooms.setdefault(v["room"], []).append(far(rx, v["rx"]))
    return min(rooms, key=lambda r: min(rooms[r])) if rx and rooms else ""


class Module(ModuleBase):
    def __init__(self, ctx, settings, meta):
        super().__init__(ctx, settings, meta)
        self.file, self.track = ctx.data_dir / "state.json", ctx.data_dir / "track.jsonl"
        self.st = {"phone": "", "phone_name": "", "rooms": [], "visits": [], "until": 0.0}
        try:
            old = json.loads(self.file.read_text("utf-8"))
            self.st.update({k: old[k] for k in self.st if k in old})
        except (OSError, ValueError, AttributeError):
            pass
        self.phones: dict[str, str] = {}
        self.wake = asyncio.Event()
        self.looking = 0.0
        self.heard: dict[str, list] = {}       # receiver -> readings in this step
        self.recent: list[dict] = []           # the latest steps
        self.last = 0.0
        self.now_in: dict | None = None        # {room, ts, samples}
        self.lines: list[str] = []
        self.score: tuple[int, int] = (0, 0)
        self.sig = ""
        self.test()

    # ---------- what is kept ----------
    def save(self) -> None:
        self.ctx.data_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.st, ensure_ascii=False), "utf-8")
        tmp.replace(self.file)

    def flush(self) -> None:
        if self.lines and (not self.track.exists() or self.track.stat().st_size < FILE_MAX):
            self.ctx.data_dir.mkdir(parents=True, exist_ok=True)
            with self.track.open("a", encoding="utf-8") as f:
                f.write("".join(self.lines))
        self.lines.clear()

    def stop(self) -> None:
        self.flush()

    # ---------- measuring ----------
    @property
    def tracking(self) -> bool:
        return time.time() < self.st["until"]

    def test(self) -> None:
        """Hide one visit at a time and see whether the others point out its room."""
        v = [x for x in self.st["visits"] if x["rx"]]
        n = {r: sum(x["room"] == r for x in v) for r in {x["room"] for x in v}}
        tried = [i for i, x in enumerate(v) if n[x["room"]] >= ENOUGH] if len(n) > 1 else []
        self.score = (sum(nearest(v[i]["rx"], v, i) == v[i]["room"] for i in tried), len(tried))

    def message(self, topic: str, payload: str) -> None:
        p = topic.split("/")
        if len(p) != 4:
            return
        try:
            x = json.loads(payload)
            rssi = float(x["rssi"])
        except (ValueError, KeyError, TypeError):
            return
        if self.looking and not SHARED.match(p[2]):
            self.phones[p[2]] = str(x.get("name") or self.phones.get(p[2]) or "")
        if p[2] == self.st["phone"]:
            self.heard.setdefault(p[3], []).append(rssi)
            self.last = time.time()

    def close_visit(self) -> None:
        v, self.now_in = self.now_in, None
        if v and len(v["samples"]) >= 3:
            self.st["visits"].append({"room": v["room"], "ts": int(v["ts"]), "rx": middle(v["samples"])})
            del self.st["visits"][:-KEEP_VISITS]
            self.test()
            self.save()

    def step(self, now: float) -> None:
        s = {r: round(statistics.median(v)) for r, v in self.heard.items()}
        self.heard = {}
        v = self.now_in
        if s:
            self.recent = [*self.recent[-3:], s]
            inside = v and now - v["ts"] >= SKIP_S + STEP_S
            if inside:
                v["samples"].append(s)
            self.lines.append(json.dumps([int(now), v["room"] if inside else "", s]) + "\n")
        elif now - self.last > 30:
            self.recent = []
        if v and now - v["ts"] >= VISIT_S:
            self.close_visit()
        if len(self.lines) >= 12:
            self.flush()
        self.redraw()

    def redraw(self) -> None:
        sig = json.dumps(self.panel(), sort_keys=True, ensure_ascii=False)
        if sig != self.sig:
            self.sig = sig
            self.panel_rev += 1

    # ---------- what is shown ----------
    def room(self, rid: str) -> str:
        return next((r["name"] for r in self.st["rooms"] if r["id"] == rid), rid)

    def panel(self) -> dict:
        st, on, v = self.st, self.tracking, self.now_in
        link = {"tab": "settings", "label": "Settings", "panel": "phone"}
        rows, sections, acts = [], [], []
        if not st["phone"]:
            rows.append({"label": "Status", "value": "Choose your phone in Settings first", "state": "degraded"})
        elif not on:
            rows.append({"label": "Status", "value": "Not tracking"})
            acts = [{"id": "start", "label": "Start tracking", "style": "primary"}]
        else:
            fresh = time.time() - self.last < 30
            rows.append({"label": "Status", "value": "Tracking" if fresh else "The phone is not heard. Is Bluetooth on?", "state": "up" if fresh else "degraded"})
            rows.append({"label": "You are in", "value": f"{self.room(v['room'])} · measuring" if v else "Press the room when you walk into one"})
            guess = nearest(middle(self.recent), st["visits"]) if len({x["room"] for x in st["visits"]}) > 1 else ""
            if guess:
                rows.append({"label": "NetMaster's guess", "value": self.room(guess)})
            acts = [{"id": "stop", "label": "Stop"}]
            if v or st["visits"]:
                acts.append({"id": "undo", "label": "Undo the last press"})
        ok, n = self.score
        if n:
            rows.append({"label": "Right room in the test", "value": f"{ok} of {n}", "state": "up" if ok >= n * .8 else "degraded" if ok >= n * .5 else "down"})
        if on:
            floors: dict[str, list] = {}
            for r in st["rooms"]:
                floors.setdefault(r["floor"], []).append(r)
            for i, (f, rs) in enumerate(floors.items()):
                sections.append({"id": f"floor{i}", "title": f or "Rooms", "open": True, "rows": [], "note": "",
                                 "actions": [{"id": "here", "label": r["name"], "value": r["id"], **({"style": "primary"} if v and v["room"] == r["id"] else {})} for r in rs]})
        count: dict[str, list] = {}
        for x in st["visits"]:
            count.setdefault(x["room"], []).append(x["rx"])
        if count:
            sections.append({"id": "done", "title": "Measured rooms", "badge": str(len(count)), "open": False, "note": "",
                             "rows": [{"label": self.room(r), "value": f"{len(c)} visits", "state": "up" if len(c) >= ENOUGH else "degraded",
                                       "detail": "\n".join(json.dumps(x, sort_keys=True) for x in c[-20:])} for r, c in sorted(count.items(), key=lambda x: self.room(x[0]))]})
        main = {"id": "track", "tab": "tools", "title": "House map", "rows": rows, "actions": acts, "sections": sections, "link": link,
                "note": "Press a room each time you walk into it. The minute after the press counts, so you can live as usual. Two visits to each room is enough to begin with." if on else ""}
        names = sorted(self.phones.items(), key=lambda x: (not x[1], (x[1] or x[0]).lower()))[:40]
        mine: list = [{"id": "look", "label": "Look for phones"}]
        if names:
            mine.insert(0, {"id": "phone", "label": "Choose", "style": "primary", "options": [{"value": k, "label": n or k} for k, n in names]})
        conf = {"id": "phone", "tab": "settings", "title": "Phone to track", "open": not st["phone"], "actions": mine,
                "rows": [{"label": "Phone", "value": st["phone_name"] or st["phone"] or "None chosen", "state": "up" if st["phone"] else "degraded"}],
                "note": "Add the phone in ESPresense (Enroll) first, so that it is always recognised."}
        if self.looking:
            conf["progress"] = {"label": "Listening for phones", "step": 1, "of": 1, "started": int(self.looking), "seconds": LOOK_S}
        if st["visits"]:
            conf["sections"] = [{"id": "data", "title": "Measurements", "open": False, "rows": [], "note": "Everything is kept only in NetMaster.",
                                 "actions": [{"id": "clear", "label": "Delete all measurements", "style": "danger"}]}]
        return {"panels": [main, conf]}

    async def action(self, action_id: str, value: str | None = None) -> str:
        st, msg = self.st, " "
        if action_id == "look":
            self.where()
            self.looking = time.time()
        elif action_id == "phone":
            if value not in self.phones:
                raise ValueError("The phone is no longer heard")
            if value != st["phone"]:           # another phone sounds different
                self.forget()
            st.update(phone=value, phone_name=self.phones[value])
            msg = "Saved"
        elif action_id == "start":
            if not st["phone"]:
                raise ValueError("Choose your phone in Settings first")
            self.where()
            st["until"], self.last = time.time() + SESSION_S, time.time()
        elif action_id == "stop":
            self.close_visit()
            self.flush()
            st["until"] = 0.0
        elif action_id == "here":
            if not self.tracking or value not in {r["id"] for r in st["rooms"]}:
                raise ValueError("Start tracking first")
            self.close_visit()
            self.now_in = {"room": value, "ts": time.time(), "samples": []}
            self.recent = []
        elif action_id == "undo":
            if self.now_in:
                self.now_in = None
            elif st["visits"]:
                st["visits"].pop()
                self.test()
        elif action_id == "clear":
            self.forget()
            msg = "Deleted"
        else:
            raise ValueError("Unknown action")
        self.save()
        self.wake.set()
        self.redraw()
        return msg

    def forget(self) -> None:
        self.st["visits"], self.now_in, self.recent, self.lines = [], None, [], []
        self.track.unlink(missing_ok=True)
        self.test()

    # ---------- listening ----------
    def where(self) -> tuple[str, str]:
        url, token = (self.settings.get("url") or "").strip().rstrip("/"), (self.settings.get("token") or "").strip()
        if url:
            if not token:
                raise ValueError("Set the access token in the module settings")
            if "://" not in url:
                url = "http://" + url
            return url.replace("http", "ws", 1) + "/api/websocket", token
        if os.environ.get("SUPERVISOR_TOKEN"):
            return SUPERVISOR.replace("http", "ws", 1) + "/core/websocket", os.environ["SUPERVISOR_TOKEN"]
        raise ValueError("Set the address of Home Assistant and an access token in the module settings")

    def set_rooms(self, areas: list, floors: list) -> None:
        fl = {f["floor_id"]: (-(f.get("level") or 0), f["name"]) for f in floors}
        rooms = [(fl.get(a.get("floor_id"), (99, "")), a["name"], a["area_id"]) for a in areas]
        self.st["rooms"] = [{"id": i, "name": n, "floor": f[1]} for f, n, i in sorted(rooms)]

    async def listen(self) -> None:
        import websockets
        url, token = self.where()
        async with websockets.connect(url, ping_interval=30, open_timeout=15, max_size=4_000_000) as ws:
            await ws.recv()
            await ws.send(json.dumps({"type": "auth", "access_token": token}))
            if json.loads(await ws.recv()).get("type") != "auth_ok":
                raise ValueError("Home Assistant refused the access token")
            look = self.looking
            topic = "espresense/devices/#" if look else f"espresense/devices/{self.st['phone']}/#"
            for i, m in enumerate(({"type": "config/area_registry/list"}, {"type": "config/floor_registry/list"}, {"type": "mqtt/subscribe", "topic": topic}), 1):
                await ws.send(json.dumps({"id": i, **m}))
            areas, nxt, phone = [], time.time() + STEP_S, self.st["phone"]
            while (self.looking == look and time.time() < look + LOOK_S) if look else (self.tracking and not self.looking and self.st["phone"] == phone):
                try:
                    m = json.loads(await asyncio.wait_for(ws.recv(), max(0.05, min(1.0, nxt - time.time()))))
                except asyncio.TimeoutError:
                    m = {}
                if m.get("type") == "result":
                    if m["id"] == 1:
                        areas = m.get("result") or []
                    elif m["id"] == 2:         # an older Home Assistant has no floors
                        self.set_rooms(areas, m.get("result") or [])
                        self.save()
                        self.redraw()
                    elif not m.get("success"):
                        code = (m.get("error") or {}).get("code")
                        raise ValueError({"unknown_command": "Home Assistant has no MQTT integration",
                                          "unauthorized": "The access token must belong to an administrator"}.get(code, "Home Assistant refused the subscription"))
                elif (m.get("event") or {}).get("topic"):
                    self.message(m["event"]["topic"], m["event"].get("payload") or "")
                now = time.time()
                if now >= nxt:
                    nxt = now + STEP_S
                    self.ok()
                    if not look:
                        self.step(now)

    async def run(self) -> None:
        wait = 5
        self.redraw()
        while True:
            self.wake.clear()
            if not self.looking and not (self.tracking and self.st["phone"]):
                if self.now_in:
                    self.close_visit()
                self.flush()
                self.ok()
                self.redraw()
                await self.wake.wait()         # nothing to do until a button is pressed
                continue
            t, look = time.time(), self.looking
            try:
                await self.listen()
                wait = 5
            except asyncio.CancelledError:
                raise
            except Exception as e:
                self.error(str(e) if type(e) is ValueError else e)
                wait = 5 if time.time() - t > 120 else min(120, wait * 2)
                if not look:
                    try:                       # a button tries again at once
                        await asyncio.wait_for(self.wake.wait(), wait)
                    except asyncio.TimeoutError:
                        pass
            if look and self.looking == look:
                self.looking = 0.0
            self.redraw()
