"""Unknown Bluetooth devices near the home, heard by ESPresense receivers.

ESPresense publishes everything it hears to MQTT. We listen through Home Assistant's websocket (mqtt/subscribe),
so no MQTT password is needed. Watching only subscribes. The one thing that writes is the calibration, and only when
the user presses a button there: it sets a receiver's own offset, absorption and maximum distance. What the receivers
had before is saved first, so it can be undone.

Most phones and watches change their Bluetooth address every quarter of an hour or so. A new address is therefore
not a new device by itself: when one goes silent and another of the same kind starts in the same room at about the
same time, it is taken for the same device (see follow()). The addresses of unknown devices are never written to
disk; what is saved is what the user marked, what belongs to the home, and a short list of alerts without addresses.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import time

from netmaster.sdk import ModuleBase

SUPERVISOR = os.environ.get("NETMASTER_SUPERVISOR_URL", "http://supervisor")  # another address only in tests
TOPICS = ("espresense/devices/#", "espresense/settings/+/config", "espresense/rooms/+/max_distance",
          "espresense/rooms/+/status", "espresense/rooms/+/name", "espresense/rooms/+/absorption",
          "espresense/rooms/+/rx_offset_rssi", "espresense/rooms/+/rx_adj_rssi")
PEOPLE = ("{{ states.person | map(attribute='state') | list | tojson }}")

TICK_S = 5
GAP_S = 60            # silent this long: no longer close
GONE_S = 900          # forgotten after this
SETTLE_S = 180        # what is here when we start listening was here before
SWAP_S = 45           # an address change: old one last heard within this of the new one's start
JUDGE_S = 80
MAX_TRACKS = 600
USUAL_N = 3           # so many visits while learning make a kind usual in a room
SHORT_LIMIT_M = 4     # a receiver that reports no further than this hears nobody outside
ABSORPTION = 2.7      # ESPresense's own standard
LIMITS = ("2", "4", "6", "10", "16")
OPEN_LIMIT_M = 16     # while measuring, so that a short limit does not hide the phone
MEASURE_S, MEASURE_MAX_S, MEASURE_N = 25, 60, 6
SPREAD_DB = 6         # more than this between the readings: not a steady measurement
OFFSET_MAX = 25
SESSION_S = 1800      # the live view closes by itself
KEEP_LOG_S = 7 * 86400
KEEP_HOME_S = 60 * 86400

# id prefix -> (name, belongs to a house rather than to a visitor). The first match counts.
KINDS = [
    (r"sd:0xfe0f", "Philips Hue lamp", True), (r"sd:0x(fe9f|fea0)", "Google speaker or Chromecast", True),
    (r"sonos:|sd:0xfe07", "Sonos speaker", True), (r"flora:|miTherm:|bthome:|ksensor:|meater:", "Sensor", True),
    (r"mikrotik:", "Network device", True), (r"apple:09", "Apple TV or HomePod", True),
    (r"apple:07", "AirPods or other headphones", False), (r"apple:findmy", "AirTag or other Find My device", False),
    (r"apple:", "Apple device", False), (r"garmin:|mifit:", "Watch or fitness band", False),
    (r"samsung:", "Samsung device", False), (r"exp:", "Phone", False), (r"msft:", "Windows computer", False),
    (r"smarttag:|tile:|itag:|trackr:|nut:|iTrack:", "Key finder", False),
    (r"iBeacon:|altBeacon:|eddy:", "Bluetooth beacon", False),
]
KINDS = [(re.compile(rx), name, house) for rx, name, house in KINDS]
# ids shared by every device of a kind; all others name one device
SHARED = re.compile(r"(sd|ad|md|apple|msft|exp|smarttag):")


def kind(dev_id: str) -> tuple[str, bool]:
    for rx, name, house in KINDS:
        if rx.match(dev_id):
            return name, house
    return "Unknown kind", False


def num(v, default: float, low: float, high: float) -> float:
    try:
        v = float(v)
    except (TypeError, ValueError):
        return default
    return min(high, max(low, v)) if v == v else default


def ago(s: float) -> str:
    m = int(s // 60)
    return "just now" if m < 1 else f"{m} min" if m < 120 else f"{m // 60} h" if m < 2880 else f"{m // 1440} days"


class Track:
    """One address, or one device when its id is its own."""
    __slots__ = ("key", "id", "name", "first", "last", "near", "near_last", "rooms", "state", "since", "followed", "log")

    def __init__(self, key: str, dev_id: str, name: str, now: float):
        self.key, self.id, self.name = key, dev_id, name
        self.first = self.last = self.since = now
        self.near = self.near_last = 0.0      # close since, last heard close
        self.rooms: dict[str, tuple[float, float]] = {}   # room -> (distance, when)
        self.state = ""                        # "" not judged, home, mine, seen, alerted
        self.followed = False                  # another address took over from this one
        self.log: dict | None = None

    def best(self, now: float) -> tuple[str, float]:
        fresh = {r: d for r, (d, t) in self.rooms.items() if t >= self.last - 20}
        r = min(fresh, key=fresh.get) if fresh else ""
        return r, fresh.get(r, 0.0)


class Module(ModuleBase):
    def __init__(self, ctx, settings, meta):
        super().__init__(ctx, settings, meta)
        s = settings
        self.near_m = num(s.get("near_m"), 5, 0.2, 100)
        self.stay_s = num(s.get("stay_min"), 2, 1, 240) * 60
        self.quiet_s = num(s.get("quiet_min"), 30, 0, 1440) * 60
        self.learn_s = num(s.get("learn_days"), 2, 0, 60) * 86400
        self.night = (num(s.get("night_from"), 23, 0, 24) % 24, num(s.get("night_to"), 6, 0, 24) % 24)
        self.when = s.get("when") or "always"
        self.tracks: dict[str, Track] = {}
        self.own: dict[str, str] = {}          # id -> name, set up in ESPresense
        self.own_cfg: dict[str, tuple] = {}    # settings topic -> the ids it gave, so a removed one goes
        self.nodes: dict[str, dict] = {}       # receivers: room -> {name, limit, online}
        self.people: list[str] = []
        self.connected = self.heard = 0.0
        self.sig = ""
        self.prune = 0.0
        # calibration
        self.ws = None
        self.next_id = 100
        self.calls: dict[int, asyncio.Future] = {}
        self.phone = ""                        # id of the phone used to measure
        self.phone_until = 0.0
        self.measuring: dict | None = None     # {room, started, rssi: [], ref}
        self.found: dict[str, dict] = {}       # room -> what the measurement gave
        self.job: asyncio.Task | None = None
        self.cal_error = ""
        self.dirty, self.saved = False, time.time()
        self.file = ctx.data_dir / "state.json"
        self.st = self._load()

    # ---------- what is kept ----------
    def _load(self) -> dict:
        st = {"learn_from": 0, "learned": False, "home": {}, "mine": {}, "usual": {}, "log": [], "alert": 0,
              "before": {}, "done": {}, "restore": {}}
        try:
            old = json.loads(self.file.read_text("utf-8"))
            st.update({k: old[k] for k in st if isinstance(old.get(k), type(st[k])) or k in ("learn_from", "alert") and isinstance(old.get(k), (int, float))})
        except (OSError, ValueError, AttributeError):
            pass
        return st

    def save(self, now: bool = False) -> None:
        self.dirty = True
        if now or time.time() - self.saved > 600:
            self.ctx.data_dir.mkdir(parents=True, exist_ok=True)
            tmp = self.file.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.st), "utf-8")
            tmp.replace(self.file)
            self.dirty, self.saved = False, time.time()

    def stop(self) -> None:
        if self.job:
            self.job.cancel()
        if self.dirty:
            self.save(True)

    # ---------- what the receivers say ----------
    def message(self, topic: str, payload: str, now: float) -> None:
        p = topic.split("/")
        if len(p) != 4:
            return
        if p[1] == "devices":
            self.device(p[3], payload, now)
        elif p[1] == "rooms":
            n = self.nodes.setdefault(p[2], {"name": "", "limit": None, "online": None, "absorption": None, "offset": None, "old": False})
            if p[3] == "status":
                n["online"] = payload == "online"
            elif p[3] == "name":
                n["name"] = payload[:40]
            else:
                try:
                    v = float(payload)
                except ValueError:
                    return                     # newer firmware empties rx_adj_rssi
                if p[3] == "max_distance":
                    n["limit"] = v
                elif p[3] == "absorption":
                    n["absorption"] = v
                elif p[3] == "rx_offset_rssi":
                    n["offset"], n["old"] = v, False
                elif p[3] == "rx_adj_rssi" and (n["old"] or n["offset"] is None):
                    n["offset"], n["old"] = -v, True   # older firmware subtracts it
        elif p[1] == "settings" and p[3] == "config":
            for i in self.own_cfg.pop(p[2], ()):
                self.own.pop(i, None)
            try:
                d = json.loads(payload)
            except ValueError:
                return
            if isinstance(d, dict):
                ids = {p[2], str(d.get("id") or p[2])}
                self.own_cfg[p[2]] = tuple(ids)
                self.own.update({i: str(d.get("name") or d.get("id") or p[2])[:60] for i in ids})

    def device(self, room: str, payload: str, now: float) -> None:
        try:
            d = json.loads(payload)
            dev, mac, dist = str(d["id"])[:80], str(d.get("mac") or "")[:20], float(d["distance"])
        except (ValueError, KeyError, TypeError):
            return
        self.heard = now
        m = self.measuring
        if m and m["room"] == room and dev == self.phone and now - m["started"] > 5:
            try:
                m["rssi"].append(float(d["rssi"]))
                m["ref"] = float(d["rssi@1m"])
            except (KeyError, TypeError, ValueError):
                pass
        if dev.startswith("node:"):
            return
        key = mac if SHARED.match(dev) and mac and dev not in self.own else dev
        t = self.tracks.get(key)
        if not t:
            if len(self.tracks) >= MAX_TRACKS:
                old = min(self.tracks.values(), key=lambda x: x.last)
                del self.tracks[old.key]
            t = self.tracks[key] = Track(key, dev, "", now)
            if now - self.connected < SETTLE_S:
                t.state = "home"
        if t.id != dev:                        # the same address, now better known
            t.id = dev
        t.name = str(d.get("name") or t.name)[:60]
        if now - t.last > GONE_S:
            t.first = t.since = now
        t.last = now
        t.rooms[room] = (dist, now)
        if dist <= self.near_m:
            if now - t.near_last > GAP_S:
                t.near = now
            t.near_last = now

    # ---------- judging ----------
    def is_own(self, t: Track) -> bool:
        return t.id in self.own or t.id.startswith(("irk:", "known:"))

    def follow(self, t: Track, now: float) -> None:
        """The same device under a new address: take over what we knew about the old one."""
        if t.followed or not SHARED.match(t.id) or t.since != t.first:
            return
        best = None
        for o in self.tracks.values():
            if (o is not t and not o.followed and o.id == t.id and o.first < t.first and now - o.last > 30
                    and abs(o.last - t.first) <= SWAP_S and set(o.rooms) & set(t.rooms)):
                if best is None or abs(o.last - t.first) < abs(best.last - t.first):
                    best = o
        if best:
            best.followed = True
            t.since = best.since
            t.state = t.state or best.state
            t.log, best.log = best.log, None
            if best.near and t.near and t.near - best.near_last <= GAP_S:
                t.near = best.near

    def armed(self, now: float) -> bool:
        if self.when == "always":
            return True
        h = time.localtime(now)
        h = h.tm_hour + h.tm_min / 60
        a, b = self.night
        night = a <= h < b if a < b else h >= a or h < b
        # a person whose place is not known counts as home; without persons nobody can be said to be home
        away = not any(p in ("home", "unknown", "unavailable") for p in self.people)
        return (night and "night" in self.when) or (away and "away" in self.when)

    def tick(self, now: float) -> None:
        st = self.st
        if not st["learn_from"]:
            st["learn_from"] = int(now)
            self.save(True)
        if not st["learned"] and now - st["learn_from"] >= self.learn_s:
            st["learned"] = True
            self.save(True)
        if now >= self.prune:
            self.prune = now + 3600
            for k in [k for k, seen in st["home"].items() if now - seen > KEEP_HOME_S]:
                del st["home"][k]
        learning = not st["learned"]
        for key, t in list(self.tracks.items()):
            if now - t.last > GONE_S:
                del self.tracks[key]
                continue
            if self.is_own(t):
                continue
            if t.first == t.last or now - t.first < 45:
                continue
            self.follow(t, now)
            if t.log is not None and now - t.last < 30:
                t.log["until"] = int(t.last)
                self.save()
            stable = not SHARED.match(t.id)
            if t.key in st["home"]:
                t.state = t.state or "home"
                if now - st["home"][t.key] > 86400:
                    st["home"][t.key] = int(now)
                    self.save()
            elif t.last - t.first > (3600 if learning else 12 * 3600) and t.state != "mine":
                # an address that lives this long belongs to something that stands here
                st["home"][t.key] = int(now)
                t.state = "home"
                self.save()
            if t.key in st["mine"]:
                t.state = "mine"
            # an address change shows within JUDGE_S, so nothing is judged before that
            if t.state or now - t.first < JUDGE_S or not t.near or now - t.near_last > GAP_S or now - t.near < self.stay_s:
                continue
            name, house = kind(t.id)
            room, dist = t.best(now)
            use = f"{t.id}|{room}"
            if learning:
                if stable:
                    st["home"][t.key] = int(now)
                else:
                    st["usual"][use] = st["usual"].get(use, 0) + 1
                t.state = "home"
                self.save()
            elif house or (not stable and self.settings.get("skip_usual", True) and st["usual"].get(use, 0) >= USUAL_N):
                t.state = "home"
            elif not self.armed(now):
                t.state = "seen"
            else:
                self.alert(t, name, room, dist, now)
        self.redraw(now)

    def alert(self, t: Track, name: str, room: str, dist: float, now: float) -> None:
        t.state = "alerted"
        told = now - self.st["alert"] >= self.quiet_s
        t.log = {"ts": int(t.near), "until": int(t.last), "kind": name, "name": self.called(t), "room": self.room(room),
                 "dist": round(dist, 1), "told": told}
        self.st["log"] = [t.log] + [x for x in self.st["log"] if now - x.get("ts", 0) < KEEP_LOG_S][:29]
        if told:
            self.st["alert"] = int(now)
            what = "\n".join(x for x in (name, self.called(t)) if x)   # one line each: they are translated by line
            self.ctx.emit("security", "warning", f"Unknown Bluetooth device near {self.room(room)}",
                          f"{what}\nAbout {dist:.1f} m away for {ago(now - t.near)}", f"bt_watch:{int(now)}", kind="unknown_bluetooth")
        self.save(True)

    # ---------- showing ----------
    def room(self, r: str) -> str:
        return (self.nodes.get(r) or {}).get("name") or r.replace("_", " ").capitalize()

    @staticmethod
    def called(t: Track) -> str:
        return t.name or (t.id[5:] if t.id.startswith("name:") else "")

    def redraw(self, now: float) -> None:
        sig = json.dumps(self.panel(now), sort_keys=True)
        if sig != self.sig:
            self.sig = sig
            self.panel_rev += 1

    def panel(self, now: float | None = None) -> dict | None:
        now = now or time.time()
        if not self.connected:
            return None
        main = self.main_panel(now)
        return {**main, "panels": [{**main, "id": "watch", "link": {"tab": "tools", "label": "Calibrate", "panel": "calibrate"}}, self.cal_panel(now)]}

    def main_panel(self, now: float) -> dict:
        st = self.st
        here = sorted((t for t in self.tracks.values() if now - t.last < 120 and not t.followed), key=lambda t: t.since)
        unknown, own, home = [], [], []
        for t in here:
            room, dist = t.best(now)
            row = {"label": self.own.get(t.id) or self.called(t) or kind(t.id)[0],
                   "value": f"{self.room(room)} · about {max(1, round(dist))} m · {ago(now - t.since)}"}
            if self.is_own(t):
                own.append(row)
            elif t.state == "mine":
                row["actions"] = [{"id": "forget", "label": "Remove", "value": t.key}] if t.key in st["mine"] else []
                own.append(row)
            elif t.state == "home" or kind(t.id)[1]:
                home.append(row)
            elif now - t.near_last < 120:
                row["state"] = "down" if t.state == "alerted" else "degraded"
                row["actions"] = [{"id": "mine", "label": "It is mine", "value": t.key}]
                unknown.append(row)
        shown = {t.key for t in here}
        own += [{"label": n, "value": "Not nearby now", "actions": [{"id": "forget", "label": "Remove", "value": k}]}
                for k, n in st["mine"].items() if k not in shown]
        learning = not st["learned"]
        left = st["learn_from"] + self.learn_s - now
        if learning:
            head = {"label": "Status", "value": f"Learning what is normal · no alerts for another {max(1, round(left / 3600))} h", "state": "degraded",
                    "actions": [{"id": "learned", "label": "Finish learning now"}]}
        elif unknown:
            head = {"label": "Status", "value": "Unknown device nearby", "state": "down" if any(r["state"] == "down" for r in unknown) else "degraded"}
        else:
            head = {"label": "Status", "value": "No unknown device nearby", "state": "up"}
        rows = [head]
        if self.when != "always" and not learning:
            rows.append({"label": "Alerts now", "value": "On" if self.armed(now) else "Off, by your settings"})
        if "away" in self.when and not self.people:
            rows.append({"label": "Tip", "value": "Home Assistant has no persons, so NetMaster cannot tell when somebody is home."})
        sections = [{"id": "unknown", "title": "Unknown devices nearby", "badge": str(len(unknown)), "open": bool(unknown), "rows": unknown,
                     "note": "" if unknown else "Nothing right now."}]
        log = [x for x in st["log"] if now - x.get("ts", 0) < KEEP_LOG_S]
        sections.append({"id": "log", "title": "Latest unknown devices", "badge": str(len(log)), "open": False,
                         "note": "Kept for 7 days, without addresses." if log else "None in the last 7 days.",
                         "rows": [{"label": time.strftime("%Y-%m-%d %H:%M", time.localtime(x["ts"])),
                                   "value": " · ".join(v for v in (x["kind"], x["name"], x["room"], f"{x['dist']} m", f"stayed {max(1, (x['until'] - x['ts']) // 60)} min",
                                                                   "" if x["told"] else "no alert of its own") if v)} for x in log]})
        sections.append({"id": "own", "title": "Your devices", "badge": str(len(own)), "open": False, "rows": own,
                         "note": "Add your phones and watches in ESPresense (Enroll) so that they are always recognised."})
        sections.append({"id": "home", "title": "Normal at home", "badge": str(len(home)), "open": False, "rows": home, "note": ""})
        nodes, short = [], 0
        for r, n in sorted(self.nodes.items(), key=lambda x: self.room(x[0])):
            lim, low = n["limit"], False
            if n["online"] is False:
                val, state = "Offline", "down"
            elif lim is None or lim <= 0:
                val, state = "No limit", "up"
            else:
                low = lim < min(SHORT_LIMIT_M, self.near_m)
                val, state = f"Hears up to {lim:g} m" + (" · short limit" if low else ""), "degraded" if low else "up"
            short += low
            nodes.append({"label": self.room(r), "value": val, "state": state})
        note = ("A receiver with a short limit drops everything further away, so somebody outside is not noticed. Raise \"Max distance\" for the "
                "receivers by doors and windows. It can change which room your own automations think a device is in.") if short else ""
        sections.append({"id": "nodes", "title": "Receivers", "badge": str(len(nodes)), "open": False, "rows": nodes, "note": note})
        if short:
            rows.append({"label": "Receivers", "value": f"{short} of {len(nodes)} have a short limit", "state": "degraded"})
        return {"title": "Bluetooth nearby", "rows": rows, "sections": sections}

    def cal_panel(self, now: float) -> dict:
        st, m = self.st, self.measuring
        rows, sections = [], []
        live = self.tracks.get(self.phone) if self.phone and now < self.phone_until else None
        chosen = bool(self.phone and now < self.phone_until)
        usable = {t.key: self.own.get(t.id) or self.called(t) or f"{kind(t.id)[0]} {t.id[-6:]}" for t in self.tracks.values()
                  if not SHARED.match(t.id) and now - t.last < 120}
        opts = [{"value": k, "label": n} for k, n in sorted(usable.items(), key=lambda x: (x[0] not in self.own, x[1].lower()))]
        pick = [{"id": "cal_phone", "label": "Choose", "options": opts}] if opts else []
        if chosen:
            name = self.own.get(self.phone) or usable.get(self.phone) or self.phone[-12:]
            fresh = live is not None and now - live.last < 60
            rows.append({"label": "1. Phone", "value": name + ("" if fresh else " · not heard right now"), "state": "up" if fresh else "degraded",
                         "actions": [{"id": "cal_stop", "label": "Change"}]})
        else:
            rows.append({"label": "1. Phone", "value": "Choose the phone to measure with" if opts else "No usable phone is heard. Hold it right next to a receiver.",
                         "state": "degraded", "actions": pick})
        on = {r: n for r, n in self.nodes.items() if n["online"] is not False}
        odd = [r for r, n in on.items() if n["absorption"] is not None and abs(n["absorption"] - ABSORPTION) > 0.05]
        rows.append({"label": "2. Same scale", "value": f"{len(odd)} receivers count distance in their own way" if odd else "All receivers count distance the same way",
                     "state": "degraded" if odd else "up", "actions": [{"id": "cal_scale", "label": "Make them equal"}] if odd else []})
        done = sum(r in st["done"] for r in on)
        rows.append({"label": "3. Measure each receiver", "value": f"{done} of {len(on)} done", "state": "up" if on and done == len(on) else "degraded"})
        for r, n in sorted(self.nodes.items(), key=lambda x: self.room(x[0])):
            f, acts, state = self.found.get(r), [], ""
            if n["online"] is False:
                val, state = "Offline", "down"
            elif m and m["room"] == r:
                val, state = "Measuring, stand still", "degraded"
            elif f:
                val = f"Says {f['says']:.1f} m at 1 m" + (" · good as it is" if abs(f["change"]) < 1 else f" · suggested change {f['change']:+d} dB")
                acts = [{"id": "cal_apply", "label": "Save", "value": r, "style": "primary"}, {"id": "cal_measure", "label": "Measure again", "value": r}]
            else:
                val = f"Measured {time.strftime('%Y-%m-%d', time.localtime(st['done'][r]))}" if r in st["done"] else "Not measured"
                state = "up" if r in st["done"] else ""
                if chosen and not m:
                    acts = [{"id": "cal_measure", "label": "Measure", "value": r}]
            rows.append({"label": self.room(r), "value": val, "state": state, "sub": True, "actions": acts})
        if chosen:
            near = sorted(((d, r) for r, (d, t) in (live.rooms.items() if live else ()) if now - t < 30))
            sections.append({"id": "live", "title": "Where the phone is heard now", "open": True, "badge": str(len(near)),
                             "rows": [{"label": self.room(r), "value": f"about {d:.1f} m" + (" · closest" if i == 0 else ""), "state": "up" if i == 0 else ""}
                                      for i, (d, r) in enumerate(near)],
                             "note": "Walk around and check that the room you are in is the closest." if near else "Not heard by any receiver."})
        lim = [{"label": self.room(r), "value": "Offline" if n["online"] is False else "No limit" if not n["limit"] else f"Hears up to {n['limit']:g} m",
                "actions": [] if n["online"] is False or m else [{"id": "cal_limit", "label": "Change", "options": [{"value": f"{r}|{v}", "label": f"{v} m"} for v in sorted(LIMITS, key=lambda v: abs(float(v) - (n["limit"] or OPEN_LIMIT_M)))]}]}
               for r, n in sorted(self.nodes.items(), key=lambda x: self.room(x[0]))]
        sections.append({"id": "limits", "title": "How far each receiver hears", "badge": str(len(lim)), "open": False, "rows": lim,
                         "note": "Do this last. About 4 m suits an inner room, and 10 m a receiver by an outer door or a window."})
        if st["before"]:
            sections.append({"id": "undo", "title": "Undo", "badge": "", "open": False, "note": "Puts back the settings each receiver had before you calibrated here.",
                             "rows": [{"label": self.room(r), "value": "Changed here", "actions": [{"id": "cal_undo", "label": "Put back", "value": r}]} for r in sorted(st["before"])]})
        out = {"id": "calibrate", "tab": "tools", "title": "Calibrate ESPresense", "rows": rows, "sections": sections,
               "note": "Hold the phone at chest height one metre from the receiver, with nothing in between, and stand still until it is done."}
        if self.cal_error:
            rows.append({"label": "Last measurement", "value": self.cal_error, "state": "down"})
        if m:
            out["progress"] = {"label": f"Measuring {self.room(m['room'])}", "step": 1, "of": 1, "started": int(m["started"]), "seconds": MEASURE_S + 5}
        return out

    # ---------- calibrating ----------
    async def publish(self, topic: str, payload: str) -> None:
        if not self.ws:
            raise ValueError("No contact with Home Assistant right now")
        self.next_id += 1
        i, f = self.next_id, asyncio.get_running_loop().create_future()
        self.calls[i] = f
        try:
            await self.ws.send(json.dumps({"id": i, "type": "call_service", "domain": "mqtt", "service": "publish",
                                           "service_data": {"topic": topic, "payload": payload, "qos": 1}}))
            if not await asyncio.wait_for(f, 10):
                raise ValueError("Home Assistant refused to change the receiver")
        except asyncio.TimeoutError:
            raise ValueError("No contact with Home Assistant right now") from None
        finally:
            self.calls.pop(i, None)

    async def set_node(self, room: str, what: str, v: float) -> None:
        """One setting of one receiver. The receiver tells its new value back; only that counts as done."""
        n = self.nodes.get(room)
        if not n or n["online"] is False:
            raise ValueError("The receiver is offline")
        if n[what] is not None and abs(n[what] - v) < 0.006:
            return
        topic = {"limit": "max_distance", "absorption": "absorption", "offset": "rx_adj_rssi" if n["old"] else "rx_offset_rssi"}[what]
        sent = f"{int(-v if n['old'] else v)}" if what == "offset" else f"{v:.2f}"
        await self.publish(f"espresense/rooms/{room}/{topic}/set", sent)
        for _ in range(120):
            if n[what] is not None and abs(n[what] - v) < 0.006:
                return
            await asyncio.sleep(0.25)
        raise ValueError("The receiver did not confirm the change")

    def remember(self, room: str) -> None:
        n = self.nodes[room]
        if room not in self.st["before"]:
            self.st["before"][room] = {"limit": self.st["restore"].get(room, n["limit"]), "absorption": n["absorption"], "offset": n["offset"]}
            self.save(True)

    async def put_back_limits(self) -> None:
        for room, v in list(self.st["restore"].items()):
            try:
                await self.set_node(room, "limit", v)
            except Exception as e:
                self.ctx.log.warning("Limit of %s not put back yet: %s", room, e)
                continue
            self.st["restore"].pop(room, None)
            self.save(True)

    async def measure(self, room: str) -> None:
        n = self.nodes[room]
        err = ""
        try:
            if n["limit"] and n["limit"] < OPEN_LIMIT_M:
                self.st["restore"].setdefault(room, n["limit"])   # on disk first: put back even after a crash
                self.save(True)
                await self.set_node(room, "limit", OPEN_LIMIT_M)
            m = self.measuring
            m["started"] = time.time()
            self.redraw(m["started"])
            while (t := time.time() - m["started"]) < MEASURE_MAX_S and (t < MEASURE_S or len(m["rssi"]) < MEASURE_N):
                await asyncio.sleep(0.5)
            v = sorted(m["rssi"])
            if len(v) < 3:
                raise ValueError("The phone was not heard. Check that Bluetooth is on and that the phone is sending.")
            mid = v[len(v) // 2] if len(v) % 2 else (v[len(v) // 2 - 1] + v[len(v) // 2]) / 2
            if v[-1 - len(v) // 5] - v[len(v) // 5] > SPREAD_DB:
                raise ValueError("The signal varied too much. Stand still and measure again.")
            off = n["offset"] or 0
            new = max(-OFFSET_MAX, min(OFFSET_MAX, round(off + m["ref"] - mid)))
            self.found[room] = {"says": 10 ** ((m["ref"] - mid) / (10 * (n["absorption"] or ABSORPTION))), "change": int(new - off), "offset": int(new)}
        except asyncio.CancelledError:
            raise
        except Exception as e:
            err = str(e)
        finally:
            self.measuring = None
        await self.put_back_limits()
        self.phone_until = time.time() + SESSION_S
        self.cal_error = err
        self.redraw(time.time())

    async def cal_action(self, a: str, value: str) -> str:
        if self.measuring and a != "cal_stop":
            raise ValueError("Wait until the measurement is done")
        self.cal_error = ""
        if a == "cal_phone":
            if value not in self.tracks:
                raise ValueError("The device is no longer nearby")
            self.phone, self.phone_until = value, time.time() + SESSION_S
            self.found.clear()
            return "Saved"
        if a == "cal_stop":
            if self.job:
                self.job.cancel()
                self.job = self.measuring = None
            self.phone = ""
            self.found.clear()
            await self.put_back_limits()
            return "Saved"
        if a == "cal_scale":
            odd = [r for r, n in self.nodes.items()
                   if n["online"] is not False and n["absorption"] is not None and abs(n["absorption"] - ABSORPTION) > 0.05]
            for r in odd:
                self.remember(r)
            got = await asyncio.gather(*(self.set_node(r, "absorption", ABSORPTION) for r in odd), return_exceptions=True)
            bad = [self.room(r) for r, x in zip(odd, got) if isinstance(x, Exception)]
            self.found.clear()
            if bad:
                raise ValueError(f"No answer from: {', '.join(bad)}")
            return "Saved"
        room, _, extra = value.partition("|")
        if room not in self.nodes:
            raise ValueError("The receiver is offline")
        if a == "cal_measure":
            if not self.phone:
                raise ValueError("Choose a phone first")
            if self.nodes[room]["offset"] is None:
                raise ValueError("This receiver does not say how it is calibrated. Update its firmware first.")
            self.found.pop(room, None)
            self.measuring = {"room": room, "started": time.time(), "rssi": [], "ref": 0.0}
            self.job = asyncio.create_task(self.measure(room))
            return "Stand still, one metre from the receiver"
        if a == "cal_apply":
            f = self.found.get(room)
            if not f:
                raise ValueError("Measure the receiver first")
            self.remember(room)
            await self.set_node(room, "offset", f["offset"])
            self.st["done"][room] = int(time.time())
            self.found.pop(room, None)
        elif a == "cal_limit":
            if extra not in LIMITS:
                raise ValueError("Unknown action")
            self.remember(room)
            await self.set_node(room, "limit", float(extra))
        elif a == "cal_undo":
            for k, v in (self.st["before"].get(room) or {}).items():
                if v is not None:
                    await self.set_node(room, k, v)
            self.st["before"].pop(room, None)
            self.st["done"].pop(room, None)
        else:
            raise ValueError("Unknown action")
        self.save(True)
        return "Saved"

    def status(self) -> dict:
        return {}

    async def action(self, action_id: str, value: str | None = None) -> str:
        now = time.time()
        if action_id.startswith("cal_"):
            try:
                return await self.cal_action(action_id, value or "")
            finally:
                self.redraw(time.time())
        msg = "Saved"
        if action_id == "mine":
            t = self.tracks.get(value or "")
            if not t:
                raise ValueError("The device is no longer nearby")
            t.state = "mine"
            if SHARED.match(t.id):
                msg = "Saved while it stays nearby. It changes address, so enroll it in ESPresense to always recognise it."
            else:
                self.st["mine"][t.key] = self.called(t) or kind(t.id)[0]
        elif action_id == "forget":
            self.st["mine"].pop(value or "", None)
            if value in self.tracks:
                self.tracks[value].state = "seen"
            msg = "Removed"
        elif action_id == "learned":
            self.st["learned"] = True
        elif action_id == "relearn":
            self.st.update(learn_from=int(now), learned=False, home={}, usual={})
            msg = "Learning again"
        else:
            raise ValueError("Unknown action")
        self.save(True)
        self.redraw(now)
        return msg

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

    async def listen(self) -> None:
        import websockets
        url, token = self.where()
        async with websockets.connect(url, ping_interval=30, open_timeout=15, max_size=4_000_000) as ws:
            await ws.recv()
            await ws.send(json.dumps({"type": "auth", "access_token": token}))
            if json.loads(await ws.recv()).get("type") != "auth_ok":
                raise ValueError("Home Assistant refused the access token")
            # after a break the addresses may all be new: start over with what is here now
            now = time.time()
            if now - self.heard > 120:
                self.tracks.clear()
                self.connected = now
            for i, topic in enumerate(TOPICS, 1):
                await ws.send(json.dumps({"id": i, "type": "mqtt/subscribe", "topic": topic}))
            people = len(TOPICS) + 1
            if "away" in self.when:
                await ws.send(json.dumps({"id": people, "type": "render_template", "template": PEOPLE}))
            nxt = now + TICK_S
            started = now
            self.ws, back = ws, now + 10       # what the receivers have now is known by then
            while True:
                try:
                    m = json.loads(await asyncio.wait_for(ws.recv(), max(0.05, nxt - time.time())))
                except asyncio.TimeoutError:
                    m = {}
                now = time.time()
                if m.get("type") == "result" and m.get("id") in self.calls:
                    f = self.calls[m["id"]]
                    if not f.done():
                        f.set_result(bool(m.get("success")))
                    continue
                if m.get("type") == "result" and (m.get("id") or 0) > 100:
                    continue                   # an answer nobody waits for any more
                if m.get("type") == "result" and not m.get("success"):
                    code = (m.get("error") or {}).get("code")
                    raise ValueError({"unknown_command": "Home Assistant has no MQTT integration",
                                      "unauthorized": "The access token must belong to an administrator"}.get(code, "Home Assistant refused the subscription"))
                ev = m.get("event") or {}
                if m.get("id") == people:
                    r = ev.get("result")
                    try:
                        r = json.loads(r) if isinstance(r, str) else r
                    except ValueError:
                        r = None
                    if isinstance(r, list):
                        self.people = [str(x) for x in r]
                elif ev.get("topic"):
                    self.message(ev["topic"], ev.get("payload") or "", now)
                if back and now >= back:
                    back = 0
                    if self.st["restore"] and not self.measuring:
                        self.job = asyncio.create_task(self.put_back_limits())
                if now >= nxt:
                    nxt = now + TICK_S
                    self.tick(now)
                    if now - max(self.heard, started) > 600:
                        if not self.last_error:
                            self.error("No data from ESPresense for 10 minutes")
                    else:
                        self.ok()

    async def run(self) -> None:
        wait = 10
        while True:
            t = time.time()
            try:
                await self.listen()
            except asyncio.CancelledError:
                raise
            except Exception as e:
                self.error(str(e) if type(e) is ValueError else e)
            finally:
                self.ws = None
            wait = 10 if time.time() - t > 120 else min(300, wait * 2)
            await self.ctx.sleep(wait)
