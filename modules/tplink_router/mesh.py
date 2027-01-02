"""The router's mesh (EasyMesh, and OneMesh on older models): on and off, its units, and adding new ones.

Everything here is what the router's own web page offers, in the same forms. A range extender with the older page
can only join and leave. Nothing is shown for a router without mesh."""
from __future__ import annotations

import asyncio
import time
from urllib.parse import urlencode

KINDS = {"easymesh": "EasyMesh", "onemesh": "OneMesh"}
RE_FORM = "admin/one_mesh?form=mesh_info"      # on a range extender
PLACES = {"bedroom": "Bedroom", "hallway": "Hallway", "kitchen": "Kitchen", "living_room": "Living room",
          "master_bedroom": "Master bedroom", "office": "Office", "study": "Study", "other": "Other place"}
NOTE = ("The Wi-Fi restarts when mesh is turned on or off. A unit that is removed goes back to factory settings, and so do TP-Link routers in the mesh when it is turned off. "
        "An extender joins by itself when it is connected to the router with WPS. A new unit takes over the main router's Wi-Fi name and password.")
NOTE_RE = "The extender's Wi-Fi restarts when mesh is turned on or off. In the mesh it uses the main router's Wi-Fi name and password."
LOOK_AGAIN_S = 3600     # a router without mesh is asked this seldom
SETTLE_S = 15           # its Wi-Fi restarts when mesh is turned on or off
CHANGE_S = 90
SEARCH_S = 120
ADD_S = 240
FOUND_KEEP_S = 900


def _list(got) -> list[dict]:
    return [x for x in got if isinstance(x, dict) and x.get("mac")] if isinstance(got, list) else []


def _same(mac: str) -> str:
    return mac.replace("-", ":").lower()


class Mesh:
    def __init__(self, router):
        self.m = router                     # the module: login, buttons and ctx
        self.kind = ""                      # a key of KINDS, or "extender"
        self.on: bool | None = None         # None: no mesh, or not known yet
        self.units: list[dict] = []
        self.found: list[dict] = []         # new units nearby
        self.found_ts = 0.0
        self.doing: dict[str, str] = {}     # "search" or a unit's MAC -> what is going on, or how it went
        self.refused: set[str] = set()      # what this router turned out not to do: not offered again
        self._asked = 0.0
        self._jobs: dict[str, asyncio.Task] = {}

    # ---------- reading ----------
    def read(self, r) -> None:
        if self.on is None and time.time() - self._asked < LOOK_AGAIN_S:
            return
        self._asked = time.time()
        was = (self.kind, self.on, self.units)
        for kind in [self.kind] if self.kind else ["extender"] if self.m.extender else KINDS:
            try:
                self.on = self._is_on(r, kind)
            except Exception:
                continue                    # keeps what was known
            if self.on is not None:
                self.kind = kind
                break
        if self.on and self.kind in KINDS:
            try:
                self.units = self._units(r)
            except Exception as e:
                self.m.ctx.log.info("mesh units: %s", type(e).__name__)
        elif not self.on:
            self.units = []
        if was != (self.kind, self.on, self.units):
            self.m.panel_rev += 1

    @staticmethod
    def _is_on(r, kind: str) -> bool | None:
        if kind == "extender":
            got = r.request(RE_FORM, "operation=read") or {}
            return {"on": True, "off": False}.get(got.get("mesh_enable")) if str(got.get("ap_support_mesh")) == "1" else None
        got = r.request(f"admin/{kind}?form={kind}_enable", "operation=read") or {}
        return {"on": True, "off": False}.get(got.get("enable"))

    def _network(self, r, form: str, **fields):
        return r.request(f"admin/{self.kind}_network?form={form}", urlencode(fields))

    def _units(self, r) -> list[dict]:
        return [{"mac": str(x["mac"]), "name": str(x.get("name") or x.get("model") or x["mac"]), "model": str(x.get("model") or ""),
                 "place": str(x.get("location") or ""), "online": x.get("status") != "disconnected",
                 "wired": x.get("connect_type") == "wire", "signal": str(x.get("signal_strength") or ""),
                 "clients": x.get("client_num", x.get("mesh_nclient_num")),
                 "router": not any(t in str(x.get("device_type") or "") for t in ("Range", "deco", "Powerline")),
                 # the router cannot remove a unit of another brand
                 "ours": str(x.get("vendor") or ("" if self.kind == "easymesh" else "TP-LINK")).upper() == "TP-LINK"}
                for x in _list(self._network(r, "mesh_sclient_list_all", operation="read"))]

    def _unit(self, mac: str) -> dict:
        unit = next((u for u in self.units if u["mac"] == mac), None)
        if not unit:
            raise ValueError("That unit is not in the mesh any more")
        return unit

    # ---------- changing (blocking) ----------
    def switch(self, on: bool) -> None:
        if self.on is None:
            raise ValueError("This router has no mesh")
        ctx, host = self.m.ctx, self.m.host

        def write(r):
            if self._is_on(r, self.kind) == on:
                return
            try:
                if self.kind == "extender":
                    # its page sends everything back when it joins
                    whole = r.request(RE_FORM, "operation=read") if on else {}
                    r.request(RE_FORM, urlencode({**whole, "operation": "write", "mesh_enable": "on" if on else "off"}))
                else:
                    r.request(f"admin/{self.kind}?form={self.kind}_enable", urlencode({"operation": "write", "enable": "on" if on else "off"}))
            except Exception as e:          # the answer may be lost as the Wi-Fi restarts: what counts is read below
                ctx.log.info("mesh: %s", type(e).__name__)
        try:
            with ctx.expect(host, "wifi"):
                self.m._with(write)
                end, now = time.monotonic() + CHANGE_S, None
                while now != on and time.monotonic() < end:
                    time.sleep(SETTLE_S)
                    try:
                        now = self.m._with(lambda r: self._is_on(r, self.kind))
                    except Exception:
                        now = None          # not back yet
                if now is None:
                    raise RuntimeError("The router has not answered since the change. Check its mesh settings.")
                self.on = now
                if now != on:
                    self.refused.add("switch")
                    raise RuntimeError("The router did not accept the change")
                self.found, self.units = [], self.units if on else []
                try:
                    self.m._with(self.read)
                except Exception:
                    pass                    # the next round reads it
        finally:
            self.m.panel_rev += 1

    def place(self, mac: str, place: str) -> None:
        if place not in PLACES:
            raise ValueError("Choose a place")
        self._unit(mac)

        def work(r):
            # the page sends the name along: take the one the router has now
            self.units = self._units(r)
            self._network(r, "mesh_sclient_detail", operation="write", name=self._unit(mac)["name"], location=place, mac=mac)
            self.units = self._units(r)
            if self._unit(mac)["place"] != place:
                self.refused.add("place")
                raise RuntimeError("The router did not accept the change")
        try:
            self.m._with(work)
        finally:
            self.m.panel_rev += 1

    def remove(self, mac: str) -> None:
        if not self._unit(mac)["ours"]:
            raise ValueError("The router cannot remove a unit of another brand")

        def work(r):
            self._network(r, "available_mesh_device_manage", operation="unlink", mac=mac)
            for _ in range(5):
                self.units = self._units(r)
                if all(u["mac"] != mac for u in self.units):
                    return
                time.sleep(3)
            raise RuntimeError("The router did not remove the unit")
        try:
            self.m._with(work)
        finally:
            self.m.panel_rev += 1

    # ---------- finding and adding: takes minutes, so it goes on by itself ----------
    def _start(self, key: str, work, text: str) -> None:
        """Runs work(). text is shown at once."""
        if any(not t.done() for t in self._jobs.values()):
            raise ValueError("Wait until the router is done")

        self.doing[key] = text

        async def run():
            try:
                await work()
            except asyncio.CancelledError:
                raise
            except Exception as e:
                self.doing[key] = str(e) or type(e).__name__
            finally:
                self.m.panel_rev += 1
        self._jobs[key] = asyncio.create_task(run())
        self.m.panel_rev += 1

    def stop(self) -> None:
        for t in self._jobs.values():
            t.cancel()

    async def _ask(self, work):
        return await self.m.ctx.to_thread(self.m._with, work)

    def _search(self, r, op: str) -> list[dict]:
        known = {u["mac"] for u in self.units}
        return [{"mac": str(x["mac"]), "name": str(x.get("model") or x["mac"]), "signal": str(x.get("signal_strength") or "")}
                for x in _list(r.request(f"admin/{self.kind}?form=search_slave", urlencode({"operation": op}))) if str(x["mac"]) not in known]

    async def _find(self) -> None:
        self.found = []
        try:
            await self._ask(lambda r: self._search(r, "start"))
        except Exception as e:
            if type(e).__name__ != "Busy" and not isinstance(e, OSError):
                self.refused.add("search")
                raise RuntimeError("The router cannot search for units") from None
            raise
        end = time.monotonic() + SEARCH_S
        while time.monotonic() < end:
            await self.m.ctx.sleep(10)
            try:
                got = await self._ask(lambda r: self._search(r, "check"))
            except Exception:
                continue
            if got and got == self.found:
                break                       # nothing new since the last look
            if got:
                self.found, self.found_ts = got, time.time()
                self.m.panel_rev += 1
        self.doing["search"] = "" if self.found else "no new units found"

    async def _add(self, mac: str) -> None:
        try:
            await self._ask(lambda r: self._network(r, "available_mesh_device_manage", operation="link", mac=mac))
        except OSError:
            pass                            # the answer may be lost
        except Exception as e:
            if type(e).__name__ == "Busy":
                raise
            raise RuntimeError("The router could not add it. Move it closer, or reset it and try again.") from None
        end = time.monotonic() + ADD_S
        while time.monotonic() < end:
            await self.m.ctx.sleep(15)
            try:
                self.units = await self._ask(self._units)
            except Exception:
                continue
            if any(u["mac"] == mac for u in self.units):
                self.found = [x for x in self.found if x["mac"] != mac]
                self.doing.pop(mac)
                return
        raise RuntimeError("The router could not add it. Move it closer, or reset it and try again.")

    # ---------- what is shown ----------
    def unit_actions(self, mac: str) -> list[dict]:
        u = next((u for u in self.units if _same(u["mac"]) == _same(mac)), None)
        if not u or not self.on:
            return []
        out = []
        if "place" not in self.refused:
            out.append({"id": "mesh_place", "label": "Set place",
                        "options": [{"value": f"{u['mac']}|{p}", "label": PLACES[p]} for p in sorted(PLACES, key=lambda p: p != u["place"])]})
        if u["ours"]:
            out.append(self.m._button("mesh_remove", u["mac"], "Remove from mesh", "Yes, remove and reset it"))
        return out

    @staticmethod
    def _signal(level: str) -> str:
        return "" if not level.isdigit() else "weak signal, move it closer" if int(level) <= 2 else "good signal"

    def panel(self) -> dict | None:
        if self.on is None:
            return None
        name, acts = self.m.name, []
        busy = any(not t.done() for t in self._jobs.values())
        if self.on and self.kind in KINDS and not busy and "search" not in self.refused:
            acts.append({"id": "mesh_find", "label": "Find units to add"})
        if "switch" not in self.refused and not busy:
            resets = self.on and any(u["ours"] and u["router"] for u in self.units)
            acts.append(self.m._button("mesh_off", "", "Turn off", "Yes, turn off and reset its routers" if resets else "Yes, turn off") if self.on
                        else self.m._button("mesh_on", "", "Turn on", "Yes, turn on"))
        value = ["on" if self.on else "off", KINDS.get(self.kind, "OneMesh")]
        if self.on and self.kind in KINDS and not self.units:
            value.append("no units yet")
        if self.doing.get("search"):
            value.append(self.doing["search"])
        rows = [{"label": name, "value": " · ".join(value), "state": "up" if self.on else "", "actions": acts}]
        for u in self.units:
            n = u["clients"]
            v = [u["model"] if u["model"] != u["name"] else "", PLACES.get(u["place"], ""),
                 *(["offline, check that it has power"] if not u["online"] else
                   ["cable" if u["wired"] else self._signal(u["signal"]), f"{n} devices" if str(n or "").isdigit() else ""])]
            rows.append({"key": u["mac"], "label": u["name"], "value": " · ".join(x for x in v if x), "sub": True,
                         "state": "up" if u["online"] else "down", "actions": [] if busy else self.unit_actions(u["mac"])})
        for x in self.found if self.on and (busy or time.time() - self.found_ts < FOUND_KEEP_S) else []:
            rows.append({"key": x["mac"], "label": x["name"], "value": " · ".join(t for t in ("new", self._signal(x["signal"]), x["mac"], self.doing.get(x["mac"], "")) if t),
                         "sub": True, "state": "", "actions": [] if busy else [self.m._button("mesh_add", x["mac"], "Add", "Yes, add it")]})
        gone = sum(not u["online"] for u in self.units)
        badges = [{"text": f"mesh units offline: {gone}", "state": "down"}] if gone else [{"text": "mesh"}] if self.on else []
        return {"id": "mesh", "router": self.m.host, "badges": badges, "place": "network/wifi", "place_label": "Wi-Fi", "list": "mesh", "title": "Mesh", "rows": rows,
                "note": NOTE_RE if self.kind == "extender" else NOTE}

    async def action(self, action_id: str, v: str) -> None:
        ctx = self.m.ctx
        if action_id == "mesh_place":
            mac, _, place = v.partition("|")
            return await ctx.to_thread(self.place, mac, place)
        if action_id == "mesh_find":
            if not self.on or self.kind not in KINDS:
                raise ValueError("This router has no mesh")
            return self._start("search", self._find, "looking for new units, up to two minutes")
        if not self.m.confirmed(action_id, v):
            return None
        if action_id in ("mesh_on", "mesh_off"):
            return await ctx.to_thread(self.switch, action_id == "mesh_on")
        if action_id == "mesh_remove":
            return await ctx.to_thread(self.remove, v)
        if not any(x["mac"] == v for x in self.found):
            raise ValueError("Search again: that unit is not in the list any more")
        return self._start(v, lambda: self._add(v), "being added, up to four minutes")
