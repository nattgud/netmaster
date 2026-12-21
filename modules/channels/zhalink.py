"""Everything that talks to ZHA in Home Assistant, in one place, so a change in ZHA is fixed here only.

NetMaster runs beside Home Assistant, not inside it, so it uses Home Assistant's websocket API (an admin
is needed for the zha/* commands). Checked against Home Assistant's ZHA code of December 2026:
    zha/devices/permit       opens the network and streams ZHA's gateway messages while it is open
                             (device_joined, raw_device_initialized, device_fully_initialized, ...).
                             It turns ZHA's debug logging on; Home Assistant turns it off again as soon as
                             the subscription ends, also when the connection drops.
    zha/devices              every device with lqi, rssi, last_seen, available, power_source, entities ...
    zha/devices/reconfigure  re-interviews and reconfigures one device and streams zha_channel_bind,
                             zha_channel_configure_reporting and zha_channel_cfg_done (without the device's
                             address, so only one runs at a time).
    system_log_event         warnings and errors, filtered to ZHA's and zigpy's loggers.
    zha/network/settings     the stick: radio type, serial port, firmware (node_info.version), channel. The
                             answer also holds the network key: only the fields named in _load_stick are kept.
    zha/network/backups/list ZHA's network backups. ZHA replaces a backup with a newer one as long as nothing changed, so
                             its time is the LAST backup of those settings, not when they began: a change lies between
                             the last sign of the old settings and the first of the new (kept in self.nets).
    zha/configuration        ZHA's options, among them consider_unavailable_battery/_mains (seconds).
    zha/topology/update      starts a neighbour scan in the background (no answer when it is done).
    zha/devices/clusters/attributes/value   reads one attribute from the device itself (allow_cache=False),
                             used as a ping; the answer is the value as text, "None" when it did not answer.
    zha_event                "device_offline" the moment ZHA gives up on a device.
    history/history_during_period   the last two days of the temperature-like values, once per start: their rhythm.
What the stick itself says comes three ways: ZHA's config entry (its state and the reason, among them the stick's
reset codes), ZHA's counter sensors on the coordinator when they are turned on, and the detailed log while it is open.
The detailed log is over a thousand lines a minute, so it is only opened for a minute when something looks wrong.
Never stored or shown: ZHA's debug log lines (they can hold keys) and anything that looks like a key.
"""
from __future__ import annotations

import asyncio
import collections
import importlib.util
import json
import os
import re
import ssl
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path


def _sibling(name: str):
    """A file beside this one, loaded fresh with it (never an older copy after an update)."""
    spec = importlib.util.spec_from_file_location(f"netmaster_module_channels_{name}", Path(__file__).with_name(f"{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


zbwatch = _sibling("zbwatch")

# ZHA's names for its gateway messages (zha.application.const)
MSG_JOINED = "device_joined"
MSG_RAW_INIT = "raw_device_initialized"
MSG_FULL_INIT = "device_fully_initialized"
MSG_REMOVED = "device_removed"
MSG_LEFT = "device_left"
DEVICE_INFO = "device_info"
PAIRING_STATUS = "pairing_status"
UNKNOWN_MODEL = "unk_model"
UNKNOWN_MANUF = "unk_manufacturer"

ZIGBEE_LOGGERS = ("homeassistant.components.zha", "zha", "zigpy", "bellows", "zigpy_znp", "zigpy_deconz",
                  "zigpy_xbee", "zigpy_zigate", "zhaquirks")
IEEE_RX = re.compile(r"\b(?:[0-9a-f]{2}:){7}[0-9a-f]{2}\b", re.I)
NWK_RX = re.compile(r"\b0x([0-9a-f]{4})\b", re.I)
SECRET_RX = re.compile(r"(?i)((?:network|link|tc|install)[_ ]?(?:key|code)\w*['\"]?\s*[=:]?\s*)\S+|\b[0-9a-f]{32,}\b|"
                       r"\b(?:[0-9a-f]{2}:){15,}[0-9a-f]{2}\b")

ZHA_DOWN_AFTER = 300   # s ZHA may be away (a Home Assistant restart) before it is an alert
BATTERY_LOW, BATTERY_OK = 15, 30   # % alert at or below, and forget the alert at or above (a new battery)
MANY = 3               # this many devices stopping at once is one alert, not one each
HANG_AFTER = 900       # s without a message from any Zigbee device before the stick itself is tested
GONE_DAYS = 30         # a device not heard for this long is counted as no longer in use
LOST_DAYS = 3          # heard this close before a stick or channel change, and not since: it did not follow
BATTERY_DROP = 30       # % lost at once: not an empty battery, but damp, cold or a bad contact
HISTORY_H = 48         # h of values read at the start, to learn how often each one changes
VALUES_EVERY = 300     # s between looks at values that stand still
BLANK_WAIT = 120       # s a sensor may show its start values (a pairing, a new battery) before it is an alert
LISTEN_S, LISTEN_EVERY = 60, 6 * 3600   # s of detailed log when something looks wrong, and how seldom
RELOADS = 3            # this many lost contacts with the stick in a day is an alert
CONF_WAIT = 40         # s after a device joined again for ZHA to start setting it up
RADIO = {"ezsp": "Silicon Labs (EZSP)", "znp": "Texas Instruments (ZNP)", "deconz": "deCONZ (ConBee/RaspBee)",
         "zigate": "ZiGate", "xbee": "Digi XBee"}
LIB_RADIO = {"bellows": "ezsp", "zigpy-znp": "znp", "zigpy_znp": "znp", "zigpy-deconz": "deconz",
             "zigpy_deconz": "deconz", "zigpy-zigate": "zigate", "zigpy-xbee": "xbee"}

# what a ZHA or zigpy message means, in plain words (first match wins). (pattern, kind, text)
KNOWN = [
    # "Check configuration" (zha/devices/reconfigure) first asks the device everything again; zigpy logs this when the
    # device does not answer and keeps the device exactly as it was. Not a failed pairing.
    (r"^Unknown device", "unknown",
     "a device ZHA does not know is sending: often one that was removed but did not hear it. Reset it and pair it again"),
    (r"Received relays from an unknown device", "unknown", "a device ZHA does not know is sending route information"),
    (r"NWK conflict", "conflict", "two devices use the same address: ZHA sorts it out, or pair one of them again"),
    (r"Couldn't open .* for joining", "noopen", "could not open this router for new devices: it did not answer"),
    (r"Failed to configure/initialize device .* after reinterview", "reconf",
     "the device answered the check, but setting it up again failed: wake it and check again"),
    (r"Re-interview failed", "reinterview",
     "did not answer when its configuration was checked: asleep or out of reach. ZHA kept the device as it was, nothing was lost"),
    (r"MAC_NO_ACK|NWK_NO_ROUTE|no route|Failed to deliver|delivery failed|DeliveryError|TimeoutError|timed out|"
     r"Failed to send request|did not respond", "noanswer",
     "did not answer: asleep, out of range or without power"),
    (r"MAC_CHANNEL_ACCESS_FAILURE|channel access|CCA", "busy",
     "the radio channel was busy: interference, often from Wi-Fi"),
    (r"NWK_TABLE_FULL|table full|MAC_TRANSACTION_OVERFLOW|buffer", "full",
     "the coordinator's tables or buffers were full: too many devices on it directly, add routers"),
    (r"Failed to bind|bind.*fail", "bind", "could not set up reporting: the device may not send updates"),
    (r"configure.*report.*fail|UNSUPPORTED_ATTRIBUTE|UNREPORTABLE", "report",
     "could not set up reporting for some values"),
    (r"interview|Failed to read|initiali[sz]", "interview", "the interview did not finish"),
    (r"leave|left the network", "left", "left the network"),
    (r"watchdog|Lost connection|connection lost|serial|reset the radio|NCP", "radio",
     "trouble with the Zigbee stick itself"),
]


# ZHA's detailed lines while it talks to a device (pairing, Check configuration, ping), in plain words. (pattern, text)
STEPS_RX = [
    (r"^New device 0x[0-9a-f]{4} .* joined the network", "joined the network"),
    (r"^Device 0x[0-9a-f]{4} .* joined the network", "joined the network again"),
    (r"left the network", "left the network"),
    (r"Requesting 'Node Descriptor'", "ZHA asks what kind of device it is"),
    (r"Got Node Descriptor", "it answered what kind of device it is"),
    (r"^\[0x[0-9a-f]{4}\] Discovering endpoints", "ZHA asks for its parts (endpoints)"),
    (r"Discovered endpoints", "it listed its parts"),
    (r"Discovering endpoint information", "ZHA asks what each part does"),
    (r"Discovered endpoint information", "it described a part"),
    (r"Discovered basic device information", "it told its maker and model"),
    (r"Removing inactive endpoint", "ZHA dropped a part that did not answer"),
    (r"mismatched security", "it sent data with the wrong security: reset it and pair it again"),
    (r"Re-interview failed", "it did not answer the check: ZHA kept it as it was"),
    (r"Device was removed during re-interview", "it was removed during the check"),
]


def redact(text: str) -> str:
    return SECRET_RX.sub(lambda m: (m.group(1) or "") + "•••", str(text))


def parse_time(v) -> float | None:
    if v in (None, "", 0):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    try:
        s = str(v).replace("Z", "+00:00")
        d = datetime.fromisoformat(s)
        return d.timestamp()
    except ValueError:
        return None


class Link:
    """One websocket to Home Assistant: commands, subscriptions and reconnecting."""

    def __init__(self, url: str, token: str):
        self.url, self.token = url, token
        self.ws = None
        self.next_id = 0
        self.waiting: dict[int, asyncio.Future] = {}
        self.subs: dict[int, callable] = {}
        self.reader = None
        self.version = ""
        self.on_close = None

    async def connect(self):
        import websockets
        ctx = None
        if self.url.startswith("wss:"):
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # often Home Assistant's own certificate
        self.ws = await websockets.connect(self.url, max_size=32 * 1024 * 1024, ping_interval=30, ssl=ctx,
                                           open_timeout=20)
        first = json.loads(await self.ws.recv())
        if first.get("type") == "auth_required":
            await self.ws.send(json.dumps({"type": "auth", "access_token": self.token}))
            ans = json.loads(await self.ws.recv())
            if ans.get("type") != "auth_ok":
                await self.ws.close()
                raise PermissionError("Home Assistant refused the token")
            self.version = ans.get("ha_version", "")
        self.reader = asyncio.create_task(self._read())

    async def _read(self):
        try:
            async for raw in self.ws:
                m = json.loads(raw)
                if m.get("type") == "result":
                    f = self.waiting.pop(m.get("id"), None)
                    if f and not f.done():
                        if m.get("success"):
                            f.set_result(m.get("result"))
                        else:
                            e = m.get("error") or {}
                            f.set_exception(HAError(e.get("code", ""), e.get("message", "")))
                elif m.get("type") == "event":
                    cb = self.subs.get(m.get("id"))
                    if cb:
                        try:
                            cb(m.get("event"))
                        except Exception:  # one bad message must not stop the reader
                            pass
        except Exception:
            pass
        finally:
            for f in self.waiting.values():
                if not f.done():
                    f.set_exception(ConnectionError("The connection to Home Assistant closed"))
            self.waiting.clear()
            self.subs.clear()
            self.ws = None
            if self.on_close:
                self.on_close()

    @property
    def up(self) -> bool:
        return self.ws is not None

    async def call(self, msg: dict, timeout: float = 30, on_event=None):
        if not self.ws:
            raise ConnectionError("Not connected to Home Assistant")
        self.next_id += 1
        mid = self.next_id
        f = asyncio.get_running_loop().create_future()
        self.waiting[mid] = f
        if on_event:
            self.subs[mid] = on_event
        await self.ws.send(json.dumps({**msg, "id": mid}))
        try:
            res = await asyncio.wait_for(f, timeout)
        except BaseException:
            self.subs.pop(mid, None)
            raise
        return (mid, res) if on_event else res

    async def unsubscribe(self, sub_id: int | None):
        if sub_id is None:
            return
        self.subs.pop(sub_id, None)
        try:
            await self.call({"type": "unsubscribe_events", "subscription": sub_id}, timeout=10)
        except Exception:
            pass

    async def close(self):
        if self.ws:
            try:
                await self.ws.close()
            except Exception:
                pass
        if self.reader:
            self.reader.cancel()


class HAError(Exception):
    def __init__(self, code, message):
        super().__init__(f"{message} ({code})" if code else message)
        self.code = code


class Zha:
    """What the panel needs to know about ZHA, kept current from Home Assistant."""

    def __init__(self, url: str, token: str, settings: dict, emit, changed, load=None, save=None):
        self.link = Link(url, token)
        self.link.on_close = self._closed
        self.settings = settings
        self.emit = emit          # emit(severity, title, detail, kind): an alert, the same way as network alerts
        self.changed = changed    # call when the panel should be drawn again
        self.save = save or (lambda data: None)  # keeps what was already told across restarts
        told = (load or (lambda: None))() or {}
        self.state = "connecting"  # connecting | ready | no_zha | error
        self.error = ""
        self.devices: dict[str, dict] = {}
        self.ent_dev: dict[str, str] = {}      # entity_id → ieee
        self.ent_state: dict[str, dict] = {}   # entity_id → {"s", "a"}
        self.ent_sub = None
        self.ent_ids: tuple = ()
        self.log: collections.OrderedDict[str, dict] = collections.OrderedDict()  # grouped, newest last
        self.offline_told: set[str] = set(told.get("offline") or [])   # devices we alerted as not responding
        self.batt_told: set[str] = set(told.get("battery") or [])      # devices we alerted for low battery
        self.zha_told = bool(told.get("zha"))                           # we alerted that ZHA is not working
        self.down_since = time.time()   # since when ZHA has not been usable (counts from start)
        self.radio_told = 0.0
        self.pair: dict | None = None           # the open pairing session
        self.joins: collections.OrderedDict[str, dict] = collections.OrderedDict()  # devices seen while pairing
        self.reconf: dict | None = None         # the running or last check of one device
        self.nwk_ieee: dict[int, str] = {}      # every short address a device has had, so older log lines can name it
        self.removed: dict[str, dict] = {}      # removed by NetMaster: {ieee: {name, ts}}, to recognise it pairing again
        self.live: collections.deque = collections.deque(maxlen=120)  # what ZHA did, in plain words, newest last
        self.watch: dict | None = None          # ZHA's detailed lines for a while (Check configuration, ping)
        self.rm_pending: dict | None = None     # a removal waiting for the second press
        self.devices_ts = 0.0
        self.stick: dict = {}        # radio, port, firmware, channel (never the keys)
        self.changes: list[dict] = []  # stick and channel changes from ZHA's backups: {"from", "ts", "kind", ...}
        self.nets: dict[str, list] = dict(told.get("nets") or {})  # network settings → [first, last time seen]
        self.unavail = {"battery": 21600, "mains": 7200}  # ZHA's consider_unavailable_* (s)
        self.stick_ts = self.nets_kept = 0.0
        self.heard_ts = 0.0          # newest message from any Zigbee device
        self.hang = {"checking": False, "checked": 0.0, "told": bool(told.get("hang")), "result": ""}
        self.change_told = float(told.get("change") or 0)  # when we last alerted about a network change
        self.change_key = str(told.get("change_key") or "")  # and which one
        self.via: dict[str, dict] = dict(told.get("via") or {})  # where a device joined: {"at" parent, "ts"}, see _parent
        self.pings: collections.OrderedDict[str, dict] = collections.OrderedDict()
        self.topo: dict | None = None  # a neighbour scan going on
        self.values_w = zbwatch.ValueWatch(told.get("was"), told.get("stuck"))
        self.stuck_told: set[str] = set(told.get("stuck_told") or [])  # devices alerted for values that stand still
        self.still: dict[str, dict] = {}        # ieee → {entity_id: {"since", "usual", "alive"}}
        self.values_ts = 0.0
        self.blank_told: set[str] = set(told.get("blank") or [])  # devices we alerted for showing only start values
        self.fell: dict[str, tuple] = {}        # ieee → (from %, to %, when) for the last sudden fall of a battery
        self.no_history: set[str] = set()       # moving values whose history is not read yet
        self.history_task = None
        self.batt_was: dict[str, float] = {}    # entity_id → last battery value
        self.counters = zbwatch.Counters()
        self.faults_told: dict[str, float] = {k: float(v) for k, v in (told.get("faults") or {}).items()}
        self.stick_ev: collections.deque = collections.deque(told.get("stick_ev") or [], maxlen=30)  # {"ts", "text", "code"}
        self.reloads_told = float(told.get("reloads") or 0)
        self.listened = 0.0
        self.life: dict[str, dict] = {}         # ieee → {"left", "joined", "conf"} from the detailed log
        self.noconf: dict[str, float] = {k: float(v) for k, v in (told.get("noconf") or {}).items()}  # joined, not set up
        self.stop = False

    # ---------- connection ----------
    def _closed(self):
        if self.pair and self.pair.get("open"):
            self.pair["open"] = False
            self.pair["ended"] = "lost"
        for j in self.joins.values():
            if j["result"] == "running":
                j["result"], j["why"] = "stuck", "lost"
        if self.reconf and self.reconf.get("running"):
            self.reconf["running"], self.reconf["lost"] = False, True
        self.watch = None  # the subscription went with the connection
        now = time.time()  # Home Assistant itself is restarting: that ZHA stopped with it says nothing about the stick
        self.stick_ev = collections.deque((e for e in self.stick_ev if e["code"] or now - e["ts"] > 60), maxlen=30)
        self.values_w.away(now)
        self.ent_sub = None
        self.ent_ids = ()
        if not self.stop:
            self.state = "connecting"
        self.changed()

    # ---------- alerts ----------
    def _keep(self):
        self.save({"offline": sorted(self.offline_told), "battery": sorted(self.batt_told), "zha": self.zha_told,
                   "hang": self.hang["told"], "change": self.change_told, "change_key": self.change_key,
                   "nets": self.nets, "via": self.via, "was": self.values_w.was,
                   "stuck": self.values_w.stuck, "stuck_told": sorted(self.stuck_told), "noconf": self.noconf, "blank": sorted(self.blank_told),
                   "faults": self.faults_told, "stick_ev": list(self.stick_ev), "reloads": self.reloads_told})

    def _health(self):
        """Alerts that depend on time: ZHA not working for a while, low batteries. Cheap: runs every few seconds."""
        now = time.time()
        if self.state == "ready":
            self.down_since = None
            if self.zha_told:
                self.zha_told = False
                self._keep()
                self.emit("notice", "Zigbee (ZHA) works again", "NetMaster can reach ZHA in Home Assistant again.", "zigbee_zha")
        else:
            self.down_since = self.down_since or now
            if not self.zha_told and self.state != "connecting" and now - self.down_since >= ZHA_DOWN_AFTER:
                self.zha_told = True
                self._keep()
                self.emit("warning", "Zigbee (ZHA) is not working",
                          (self.error or "ZHA is not available") + ". Your Zigbee devices may not work until it runs again.",
                          "zigbee_zha")
        if self.state != "ready":
            return
        changed = False
        for ieee, d in self.devices.items():
            b = self.battery(ieee)
            if b is None or d["coordinator"]:
                continue
            if b <= BATTERY_LOW and ieee not in self.batt_told:
                if ieee not in self.blank_told and self.blank(ieee):
                    continue  # _blank_watch tells both at once
                self.batt_told.add(ieee)
                changed = True
                self.add_log("warning", d["name"], f"battery {b} %", "", ieee=ieee, kind="battery")
                self.emit("warning", f"Zigbee device {d['name']} has low battery",
                          f"Battery {b} %. Replace it soon, or the device stops working.", "zigbee_battery")
            elif b >= BATTERY_OK and ieee in self.batt_told:
                self.batt_told.discard(ieee)
                changed = True
        if changed:
            self._keep()
        self._blank_watch(now)
        self._hang_watch(now)
        self._change_watch(now)
        self._conf_watch(now)
        if now - self.values_ts >= VALUES_EVERY:
            self.values_ts = now
            self._values_watch(now)
            self._stick_watch(now)

    # ---------- values that stand still ----------
    def moving(self, ieee) -> list[str]:
        """The device's values that normally never stand still."""
        return [e for e in self.devices.get(ieee, {}).get("entities", [])
                if (self.ent_state.get(e) or {}).get("a", {}).get("device_class") in zbwatch.MOVING]

    def still_what(self, ieee) -> tuple[str, float, float, bool] | None:
        """(which values, since, their usual rhythm, does the device itself still send) when some stand still."""
        s = self.still.get(ieee)
        if not s:
            return None
        kinds = sorted({zbwatch.MOVING.get((self.ent_state.get(e) or {}).get("a", {}).get("device_class"), "") for e in s} - {""})
        what = kinds[0] if len(kinds) == 1 else "temperature and humidity" if kinds == ["humidity", "temperature"] else "several values"
        return what, min(v["since"] for v in s.values()), max(v["usual"] for v in s.values()), any(v["alive"] for v in s.values())

    def blank(self, ieee) -> float | None:
        """Since when a sensor shows exactly its start values, which are not readings, or None."""
        got = {}
        for e in self.moving(ieee):
            st = self.ent_state[e]
            v = zbwatch.number(st["s"])
            if v is not None and (e in self.values_w.fine or ieee in self.blank_told):
                if st["a"].get("unit_of_measurement") == "°F":
                    v = round((v - 32) / 1.8, 1)
                got[st["a"]["device_class"]] = (v, st["t"])
        t, h = got.get("temperature"), got.get("humidity")
        return max(t[1], h[1]) if t and h and (t[0], h[0]) == zbwatch.BLANK and abs(t[1] - h[1]) < 60 else None

    def _blank_watch(self, now):
        for ieee, d in self.devices.items():
            since = self.blank(ieee) if d["available"] else None
            told = ieee in self.blank_told
            if since and not told and now - since >= BLANK_WAIT:
                self.blank_told.add(ieee)
                old, new, at = self.fell.get(ieee) or (0, 0, 0)
                b = self.battery(ieee)
                if b is not None and b <= BATTERY_LOW:
                    self.batt_told.add(ieee)
                self.add_log("warning", d["name"], "sends no real readings", "", ieee=ieee, kind="blank")
                self.emit("warning", f"Zigbee device {d['name']} sends no real readings",
                          "It shows exactly 22 °C and 80 %, which this kind of sensor sends when it has restarted and gets "
                          "nothing from its measuring part. " +
                          (f"Its battery fell from {old} % to {new} % at the same time. " if abs(at - since) < 600 else "") +
                          "Often the battery is weak, its contact is bad or the sensor is damp: clean the contacts, let it "
                          "dry and put in a fresh battery. If it comes back, the sensor is broken.", "zigbee_values")
            elif told and not since and d["available"] and all(
                    zbwatch.number(self.ent_state[e]["s"]) is not None for e in self.moving(ieee)) and self.moving(ieee):
                self.blank_told.discard(ieee)
                self.add_log("info", d["name"], "sends real readings again", "", ieee=ieee, kind="blank")
            else:
                continue
            self._keep()
            self.changed()

    def _values_watch(self, now):
        before = {k: sorted(v) for k, v in self.still.items()}
        self.still, changed = {}, False
        for ieee, d in self.devices.items():
            if d["coordinator"] or not d["available"]:
                continue
            eids = [e for e in self.moving(ieee) if e not in self.no_history]
            found = self.values_w.check(eids, d["seen"], now) if eids else {}
            if found:
                self.still[ieee] = found
            elif ieee in self.stuck_told and eids and all(
                    self.values_w.t.get(e) and self.values_w.t[e]["ts"] > now - 3600 for e in eids):
                self.stuck_told.discard(ieee)
                self.add_log("info", d["name"], "its values change again", "", ieee=ieee, kind="stuck")
                changed = True
        # a device that is quiet altogether shows in the list, and ZHA's own alert follows
        new = [i for i, found in self.still.items() if i not in self.stuck_told and i not in self.blank_told
               and any(v["alive"] or v.get("again") for v in found.values())]
        if len(new) >= MANY:
            self.emit("warning", "Several Zigbee sensors stopped changing at the same time",
                      ", ".join(self.devices[i]["name"] for i in new) + ". When many stop at once, the cause is usually "
                      "shared: the Zigbee stick, ZHA, or a router device they reach the network through.", "zigbee_values")
            self._listen("stick")
        for ieee in new:
            self.stuck_told.add(ieee)
            changed = True
            d = self.devices[ieee]
            what, since, usual, alive = self.still_what(ieee)
            hours, mins = max(1, round((now - since) / 3600)), max(1, round(usual / 60))
            self.add_log("warning", d["name"], f"{what} stopped changing", "", ieee=ieee, kind="stuck")
            if len(new) >= MANY:
                continue
            self.emit("warning", f"Zigbee device {d['name']}: {what} stopped changing",
                      f"No change for {hours} h, but it usually changes every {mins} min. " +
                      ("The device itself still sends, so its reporting or the sensor has stopped. " if alive else
                       "The device sends nothing else either. ") +
                      "Press its button and then Check configuration in NetMaster. If it does not help, pair it again "
                      "without removing it first. Damp can also lock a sensor.", "zigbee_values")
        if changed:
            self._keep()
        if {k: sorted(v) for k, v in self.still.items()} != before:
            self.changed()

    async def _load_history(self):
        """How often each value usually changes, from Home Assistant's history: a few values at a time, once."""
        try:
            await asyncio.sleep(20)  # let Home Assistant and ZHA settle first
            while self.no_history and self.link.up:
                part = sorted(self.no_history)[:4]
                start = datetime.now(timezone.utc) - timedelta(hours=HISTORY_H)
                try:
                    res = await self.link.call({"type": "history/history_during_period", "start_time": start.isoformat(),
                                                "entity_ids": part, "minimal_response": True, "no_attributes": True,
                                                "significant_changes_only": False}, timeout=60) or {}
                except (HAError, asyncio.TimeoutError):
                    res = {}  # no recorder, or a busy one: the rhythm is learned as values come
                for eid in part:
                    rows = [(float(x.get("lc") or x["lu"]), x.get("s")) for x in res.get(eid) or [] if x.get("lc") or x.get("lu")]
                    st = self.ent_state.get(eid)
                    self.values_w.history(eid, rows + ([(st["t"], st["s"])] if st else []))
                    self.no_history.discard(eid)
                await asyncio.sleep(2)
        except Exception:
            pass  # tried again when the next value arrives
        finally:
            self.history_task = None

    def _value(self, eid, s, ts):
        """A state arrived for a Zigbee entity: battery falls, and the values that should move."""
        a = (self.ent_state.get(eid) or {}).get("a") or {}
        cls = a.get("device_class")
        if cls in zbwatch.MOVING:
            if eid not in self.values_w.t:
                self.no_history.add(eid)
            if eid not in self.no_history:
                self.values_w.feed(eid, s, ts, time.time())
        elif cls == "battery" and a.get("unit_of_measurement") == "%":
            b = zbwatch.number(s)
            if b is None:
                return
            old, self.batt_was[eid] = self.batt_was.get(eid), b
            ieee = self.ent_dev.get(eid) or ""
            d = self.devices.get(ieee)
            if old is not None and old - b >= BATTERY_DROP and d:
                self.fell[ieee] = (round(old), round(b), ts)
                both = ieee not in self.blank_told and self.blank(ieee)  # _blank_watch tells both at once
                if b <= BATTERY_LOW and not both:
                    self.batt_told.add(ieee)  # this alert says more than the one for a low battery
                    self._keep()
                self.add_log("warning", d["name"], f"battery fell from {round(old)} % to {round(b)} %", "", ieee=ieee, kind="battery")
                if both:
                    return
                self.emit("warning", f"Zigbee device {d['name']}: battery fell from {round(old)} % to {round(b)} %",
                          "A battery does not empty that fast. Often it is damp, cold or a bad contact: check that the sensor "
                          "is dry and the battery sits firmly, and that its values still change.", "zigbee_battery")

    # ---------- joined, but not set up ----------
    def _conf_watch(self, now):
        """A device that left and joined again with the same address: ZHA takes it as known and does not set up its
        reporting again, but a device that was reset has forgotten it."""
        for ieee, x in list(self.life.items()):
            if not x.get("joined") or now - x["joined"] < CONF_WAIT:
                continue
            if (self.joins.get(ieee) or {}).get("result") == "running":
                continue
            del self.life[ieee]
            d = self.devices.get(ieee)
            if not d or not x.get("left") or x["left"] > x["joined"] or x.get("conf", 0) >= x["joined"]:
                continue
            self.noconf[ieee] = x["joined"]
            self._keep()
            self.add_log("warning", d["name"], "joined again, but ZHA did not set up its reporting", "", ieee=ieee, kind="noconf")
            self.emit("warning", f"Zigbee device {d['name']} joined, but its reporting is not set up",
                      "It left and joined again, and ZHA did not set up its reporting a second time. Its values may stand "
                      "still. Press its button and then Check configuration in NetMaster.", "zigbee_values")
            self.changed()
        for ieee, ts in list(self.noconf.items()):  # its values keep coming 20 minutes later: it was fine after all
            moved = [self.values_w.t[e]["ts"] for e in self.moving(ieee) if e in self.values_w.t]
            if moved and min(moved) > ts + 1200:
                self._set_up(ieee)

    def _set_up(self, ieee):
        if self.noconf.pop(ieee, None) is not None:
            self._keep()
            self.changed()

    # ---------- what the stick says ----------
    def stick_event(self, text: str, code: bool, ts=None):
        """code: the stick or its driver named the fault itself; otherwise ZHA only started over."""
        ts = ts or time.time()
        for e in reversed(self.stick_ev):
            if abs(ts - e["ts"]) < 120:  # the same fault, told by another source
                if code and not e["code"]:
                    e["text"], e["code"] = text, True
                    self._stick_alert(e)
                    self._keep()
                return
        e = {"ts": ts, "text": text, "code": code}
        self.stick_ev = collections.deque(sorted([*self.stick_ev, e], key=lambda x: x["ts"]), maxlen=30)
        self.add_log("error" if code else "warning", "Zigbee stick", text, "", kind="stick", ts=ts)
        self._keep()
        if code:
            self._stick_alert(e)
        self.changed()

    def _stick_alert(self, e):
        now = time.time()
        if now - e["ts"] > 3600 or now - self.radio_told < 3600:
            return
        self.radio_told = now
        self.emit("warning", "Problem with the Zigbee stick",
                  f"The stick itself reports: {e['text']}. ZHA connects again by itself. If it keeps happening: use a USB 2 "
                  "port and an extension cable, check the computer's power supply, and that no other program uses the "
                  "stick.", "zigbee_zha")

    def _stick_watch(self, now):
        n = sum(1 for e in self.stick_ev if now - e["ts"] < 86400)
        if n >= RELOADS and now - self.reloads_told > 86400:
            self.reloads_told = now
            self._keep()
            self.emit("warning", "ZHA keeps losing the Zigbee stick",
                      f"ZHA has started over {n} times in the last day. While it does, no Zigbee device works and values are "
                      "missed. Use a USB 2 port and an extension cable, and check the computer's power supply.", "zigbee_zha")
        for text, count in self.counters.faults(now).items():
            if now - self.faults_told.get(text, 0) > 86400:
                self.faults_told[text] = now
                self._keep()
                self.add_log("warning", "Zigbee stick", text, "", kind=text)
                self.emit("warning", "The Zigbee stick counts errors", f"In the last day: {text} ({count}). Counted by "
                          "the stick itself. The Zigbee stick box in NetMaster shows all its counters.", "zigbee_zha")

    def _stick_said(self, kind: str, x: dict, text: str):
        """One line from the stick, while the detailed log is open."""
        if kind == "counters":
            self.counters.feed(x, time.time())
            return
        if kind in ("reset", "down"):
            self.stick_event(x.get("text") or "the stick says the network is down", True)
            return
        ieee = self.nwk_ieee.get(x["nwk"]) or next((i for i, j in self.joins.items() if j.get("nwk") == x["nwk"]), "")
        d = self.devices.get(ieee) or {}
        plain = {"undelivered": "the stick could not deliver a message to it",
                 "noroute": "the stick lost the way to it",
                 "asleep": "it did not fetch its message in time: asleep or out of reach"}[kind]
        who = d.get("name") or f"0x{x['nwk']:04x}"
        raw = redact(text.split("'messageContents'")[0])[:600]  # never what the message held
        self.live.append({"ts": time.time(), "who": who, "ieee": ieee, "text": plain, "level": "warning", "raw": raw})
        self.add_log("warning", who, plain, raw, ieee=ieee, kind=kind)
        self.changed()

    def _listen(self, why: str):
        """Something looks wrong: hear the stick itself for a minute (seldom, the detailed log is heavy)."""
        if time.time() - self.listened > LISTEN_EVERY and self.link.up and self.state == "ready":
            self.listened = time.time()
            asyncio.ensure_future(self.watch_log(why, LISTEN_S))

    def counters_off(self) -> bool:
        """The stick can count its own errors, but Home Assistant does not get them."""
        c = next((d for d in self.devices.values() if d["coordinator"]), None)
        return bool(c and self.stick.get("radio") == "ezsp" and not any(
            zbwatch.counter_of(e).startswith("ASH_") for e in c["entities"]))

    async def follow_counters(self) -> int:
        """Turn on ZHA's sensors for the stick's error counters. Home Assistant then restarts ZHA by itself."""
        c = next((d for d in self.devices.values() if d["coordinator"]), None)
        if self.state != "ready" or not c:
            raise RuntimeError(self.error or "ZHA is not ready")
        n = 0
        for e in await self.link.call({"type": "config/entity_registry/list"}, timeout=60) or []:
            uid = str(e.get("unique_id") or "")
            if e.get("platform") == "zha" and e.get("disabled_by") == "integration" and "counters" in uid and \
                    uid.lower().replace("-", ":").startswith(c["ieee"].lower()) and zbwatch.counter_of(uid):
                await self.link.call({"type": "config/entity_registry/update", "entity_id": e["entity_id"], "disabled_by": None})
                n += 1
        if not n:
            raise RuntimeError("ZHA has no such counters for this stick")
        return n

    def _hang_watch(self, now):
        """No message from any device for a while: test the stick by pinging a few routers."""
        if self.hang["checking"] or not self.heard_ts:
            return
        silent = now - self.heard_ts
        if silent < HANG_AFTER:
            if self.hang["told"]:
                self.hang["told"], self.hang["result"] = False, ""
                self._keep()
                self.emit("notice", "The Zigbee stick answers again", "Zigbee devices are heard again.", "zigbee_zha")
                self.changed()
            return
        if now - self.hang["checked"] >= HANG_AFTER:
            self.hang["checking"], self.hang["started"] = True, now
            asyncio.ensure_future(self._hang_check())

    async def _hang_check(self):
        try:
            try:
                await self.refresh_devices()
            except Exception:
                pass
            if time.time() - self.heard_ts < HANG_AFTER:
                return
            self._listen("stick")
            routers = sorted((d for d in self.devices.values() if d["type"] == "Router" and d["available"] and d["ep"]),
                             key=lambda d: -(d["seen"] or 0))[:3]
            mins = round((time.time() - self.heard_ts) / 60)
            answered = 0
            for d in routers:
                if (await self.ping(d["ieee"], quiet=True)).get("ok"):
                    answered += 1
                    break
            if routers and not answered:
                self.hang["result"] = _n(len(routers), f"no message for {mins} min, and 1 router did not answer a ping",
                                         f"no message for {mins} min, and {{}} routers did not answer a ping")
                if not self.hang["told"]:
                    self.hang["told"] = True
                    self._keep()
                    self.emit("critical", "The Zigbee stick is not answering",
                              f"No Zigbee device has been heard for {mins} minutes, and the routers NetMaster tried did "
                              "not answer. The stick may have hung: restart ZHA (Settings → Devices & services → "
                              "Zigbee → Reload), or pull the stick out and put it back.", "zigbee_zha")
            elif routers:
                self.hang["result"] = f"quiet for {mins} min, but a router answered: the stick works"
            else:
                self.hang["result"] = f"quiet for {mins} min; there is no router to test the stick with"
        finally:
            self.hang["checking"], self.hang["checked"] = False, time.time()
            self.changed()

    def last_change(self) -> dict | None:
        """The newest stick or channel change in the last GONE_DAYS days."""
        c = self.changes[-1] if self.changes else None
        return c if c and time.time() - c["ts"] < GONE_DAYS * 86400 else None

    def lost_since_change(self) -> list[dict]:
        """Devices heard in the days just before the last change but not since: they did not follow it. When it is not
        known well when it happened, only those not heard since before it can have happened."""
        c = self.last_change()
        if not c:
            return []
        at = c["ts"] if exact(c) else c["from"]
        return [d for d in self.devices.values() if not d["coordinator"] and d["seen"] and d["seen"] < at
                and at - d["seen"] < LOST_DAYS * 86400]

    def gone(self, d) -> bool:
        return bool(not d["available"] and (not d["seen"] or time.time() - d["seen"] > GONE_DAYS * 86400))

    def _change_watch(self, now):
        c = self.last_change()
        if not c or c["key"] == self.change_key or now - c["ts"] < 3600 or not self.devices:
            return
        told, self.change_key = not self.change_key and self.change_told > c["from"], c["key"]  # told by an older version
        self.change_told = now
        self._keep()
        lost = [] if told else self.lost_since_change()
        if lost:
            what = "the new stick" if c["kind"] == "stick" else "the channel change"
            self.emit("warning", _n(len(lost), "1 Zigbee device not heard since " + what, "{} Zigbee devices not heard since " + what),
                      ", ".join(d["name"] for d in lost) + ". Devices that slept through the change may still be on "
                      "the old network. Wake each by pressing its button; if it is not heard within a minute, pair "
                      "it again without removing it first.", "zigbee_change")

    # ---------- the stick ----------
    async def _load_stick(self):
        """Radio, port, firmware and channel; when the stick or channel changed; ZHA's unavailable limits."""
        self.stick_ts = time.time()
        try:
            r = await self.link.call({"type": "zha/network/settings"}, timeout=30) or {}
            dev = r.get("device") or {}
            st = r.get("settings") or {}
            node, net = st.get("node_info") or {}, st.get("network_info") or {}
            self.stick = {"radio": str(r.get("radio_type") or "").lower(), "path": str(dev.get("path") or ""),
                          "baud": dev.get("baudrate"), "flow": dev.get("flow_control"), "fw": node.get("version") or "",
                          "model": node.get("model") or "", "manuf": node.get("manufacturer") or "",
                          "ieee": str(node.get("ieee") or ""), "channel": net.get("channel"),
                          "pan": net.get("pan_id"), "update_id": net.get("nwk_update_id"), "lib": net.get("source") or ""}
        except Exception as e:
            self.stick = {"error": str(e)[:200]}
        try:
            cfg = ((await self.link.call({"type": "zha/configuration"}, timeout=30) or {}).get("data") or {}).get("zha_options") or {}
            self.unavail = {"battery": int(cfg.get("consider_unavailable_battery") or 21600),
                            "mains": int(cfg.get("consider_unavailable_mains") or 7200)}
        except Exception:
            pass
        try:
            rows = await self.link.call({"type": "zha/network/backups/list"}, timeout=30) or []
            before = {k: v[0] for k, v in self.nets.items()}
            if self.stick.get("channel"):
                see_net(self.nets, net_key(net), self.stick_ts)
            self.changes = network_changes(rows, self.nets)
            if before != {k: v[0] for k, v in self.nets.items()} or time.time() - self.nets_kept > 3000:
                self.nets_kept = time.time()
                self._keep()
        except Exception:
            pass
        self.changed()

    async def ping(self, ieee: str, quiet=False) -> dict:
        """Reads the device's manufacturer name from the device itself, and times the answer."""
        d = self.devices.get(ieee)
        if not d:
            raise RuntimeError("ZHA does not know that device")
        if not d["ep"]:
            raise RuntimeError("That device has no basic cluster to read from")
        r = {"ieee": ieee, "name": d["name"], "start": time.time(), "running": True, "ok": False, "ms": None, "why": ""}
        if not quiet:
            await self.watch_log("ping", 60)
            self.pings[ieee] = r
            self.pings.move_to_end(ieee)
            while len(self.pings) > 6:
                self.pings.popitem(last=False)
            self.changed()
        try:
            ans = await self.link.call({"type": "zha/devices/clusters/attributes/value", "ieee": ieee, "endpoint_id": d["ep"],
                                        "cluster_id": 0, "cluster_type": "in", "attribute": 4}, timeout=30)
            r["ok"] = ans not in (None, "None", "")
            r["why"] = "" if r["ok"] else "no answer"
        except asyncio.TimeoutError:
            r["why"] = "no answer within 30 s"
        except Exception as e:
            r["why"] = str(e)[:160] or "no answer"
        r["ms"], r["running"] = round((time.time() - r["start"]) * 1000), False
        if r["ok"]:
            self.heard_ts = max(self.heard_ts, time.time())
        if not quiet:
            self.changed()
        return r

    async def scan_neighbours(self):
        if self.topo and time.time() - self.topo["start"] < 300:
            raise RuntimeError("A neighbour scan is already running")
        await self.link.call({"type": "zha/topology/update"}, timeout=30)
        self.topo = {"start": time.time()}
        self.changed()
        asyncio.ensure_future(self._after_topology())

    async def _after_topology(self):
        for wait in (90, 150):  # ZHA scans the routers one by one in the background, and says nothing when done
            await asyncio.sleep(wait)
            if wait == 150 and self.topo:
                for v in self.via.values():  # the tables are now newer than these
                    if v["ts"] < self.topo["start"]:
                        v["ts"] = 0
            try:
                await self.refresh_devices()
            except Exception:
                pass
            self.changed()
        self.topo = None
        self.changed()

    async def run(self, sleep):
        delay = 15
        while not self.stop:
            try:
                await self.link.connect()
                await self._start()
                delay = 15
                while self.link.up and not self.stop:
                    await self._tick()
                    self._health()
                    await sleep(2)
            except asyncio.CancelledError:
                raise
            except PermissionError as e:
                self.state, self.error = "error", str(e)
            except HAError as e:
                if e.code == "unauthorized":
                    self.state = "error"
                    self.error = ("Home Assistant only lets an administrator use ZHA's tools: add a long-lived token "
                                  "from an admin user in the module settings")
                elif e.code == "unknown_command":
                    self.state, self.error = "no_zha", "ZHA is not loaded in Home Assistant"
                else:
                    self.state, self.error = "error", str(e)[:300]
            except Exception as e:
                self.state, self.error = "error", f"Could not reach Home Assistant: {e}"[:300]
            self.changed()
            await self.link.close()
            if self.stop:
                break
            for _ in range(max(1, delay // 15)):  # keep checking how long ZHA has been away while waiting
                self._health()
                await sleep(15)
            delay = min(delay * 2, 300)

    async def close(self):
        self.stop = True
        await self.end_watch()
        await self.end_pairing()
        await self.link.close()

    async def _start(self):
        entries = await self.link.call({"type": "config_entries/get", "domain": "zha"})
        if not any(e.get("state") == "loaded" for e in entries or []):
            self.state, self.error = "no_zha", "ZHA is not set up or not running in Home Assistant"
        else:
            await self.refresh_devices()  # first, so the log can name the devices
            self.state, self.error = "ready", ""
            await self._load_stick()
        await self.link.call({"type": "subscribe_events", "event_type": "system_log_event"}, on_event=self._log_event)
        await self.link.call({"type": "subscribe_events", "event_type": "zha_event"}, on_event=self._zha_event)
        await self.link.call({"type": "config_entries/subscribe", "type_filter": ["device", "hub", "service"]},
                             on_event=self._entry_event)
        try:  # what was logged before NetMaster connected
            for e in await self.link.call({"type": "system_log/list"}) or []:
                self._log_event({"data": e}, quiet=True)
        except Exception:
            pass
        self.changed()

    def _zha_event(self, ev):
        if ((ev or {}).get("data") or {}).get("device_event_type") == "device_offline":
            self._refresh_soon(1)  # at once, not at the next look at the device list

    def _entry_event(self, ev):
        for ch in ev if isinstance(ev, list) else [ev]:
            entry = (ch or {}).get("entry") or {}
            if entry.get("domain") != "zha":
                continue
            st = entry.get("state")
            why = zbwatch.reset_text(str(entry.get("reason") or ""))
            if why:
                self.stick_event(why, True)
            if st == "loaded" and self.state != "ready":
                asyncio.ensure_future(self._reload_after_zha())
            elif st and st != "loaded" and self.state == "ready":
                self.state, self.error = "no_zha", "ZHA is restarting or stopped in Home Assistant"
                if entry.get("disabled_by") is None:
                    self.stick_event("ZHA started over: it lost the stick, or was reloaded", False)
                if self.pair and self.pair.get("open"):
                    self.pair["open"], self.pair["ended"] = False, "zha"
                for j in self.joins.values():
                    if j["result"] == "running":
                        j["result"], j["why"] = "stuck", "zha"
                self.changed()

    async def _reload_after_zha(self):
        await asyncio.sleep(5)
        if self.state == "ready":
            return
        try:
            await self.refresh_devices()
            self.state, self.error = "ready", ""
            await self._load_stick()
        except Exception as e:
            self.error = str(e)[:300]
        self.changed()

    # ---------- devices ----------
    async def refresh_devices(self):
        devs = await self.link.call({"type": "zha/devices"}, timeout=60)
        old = self.devices
        self.devices = {}
        ent_dev = {}
        parent = {}
        for d in devs or []:  # a router's (or the stick's) neighbour table names its children
            for n in d.get("neighbors") or []:
                if str(n.get("relationship") or "").split(".")[-1].lower() == "child" and n.get("ieee"):
                    parent.setdefault(str(n["ieee"]), []).append(str(d.get("ieee")))
        for d in devs or []:
            ieee = str(d.get("ieee"))
            ents = [e.get("entity_id") for e in d.get("entities") or [] if e.get("entity_id")]
            for e in ents:
                ent_dev[e] = ieee
            self.devices[ieee] = {
                "ieee": ieee, "nwk": d.get("nwk"), "name": d.get("user_given_name") or d.get("name") or ieee,
                "model": d.get("model"), "manuf": d.get("manufacturer"), "quirk": d.get("quirk_class") if d.get("quirk_applied") else "",
                "power": d.get("power_source") or "", "type": d.get("device_type") or "", "lqi": d.get("lqi"),
                "rssi": d.get("rssi"), "seen": parse_time(d.get("last_seen")), "available": d.get("available", True),
                "coordinator": bool(d.get("active_coordinator")), "entities": ents,
                "neighbors": len(d.get("neighbors") or []), "parent": self._parent(ieee, parent.get(ieee) or []), "ep": basic_endpoint(d),
            }
            try:
                self.nwk_ieee[int(d.get("nwk"))] = ieee
            except (TypeError, ValueError):
                pass
            if not self.devices[ieee]["coordinator"] and self.devices[ieee]["seen"]:
                self.heard_ts = max(self.heard_ts, min(self.devices[ieee]["seen"], time.time()))
        self.ent_dev = ent_dev
        self.devices_ts = time.time()
        self._availability(old)
        ids = tuple(sorted(ent_dev))
        if ids != self.ent_ids:
            await self._watch_entities(ids)

    def _parent(self, ieee: str, listed: list[str]) -> str:
        """The device it talks through. ZHA's neighbour tables are hours old, and the router it left may still list it:
        what the stick said when it joined goes first, until the tables agree or a newer scan says otherwise."""
        v = self.via.get(ieee)
        if v and (listed == [v["at"]] or v["at"] not in listed and time.time() - v["ts"] > 86400):
            v = None
            del self.via[ieee]
        return v["at"] if v else listed[-1] if listed else ""

    def _availability(self, old):
        gone, back = [], []
        for ieee, d in self.devices.items():
            if d["coordinator"]:
                continue
            before = old.get(ieee)
            if not d["available"] and ieee not in self.offline_told and (before is None or before["available"] or not old):
                # newly not responding; also one that was already down when NetMaster started and was never told
                if before is not None:
                    self.add_log("down", d["name"], "stopped responding", "", ieee=ieee)
                self.offline_told.add(ieee)
                gone.append(d)
            elif d["available"] and ieee in self.offline_told:
                self.add_log("info", d["name"], "is back", "", ieee=ieee)
                self.offline_told.discard(ieee)
                back.append(d)
        if len(gone) >= MANY:
            self.emit("critical", f"{len(gone)} Zigbee devices stopped responding",
                      ("At the same time: " if old else "Not responding: ") + ", ".join(d["name"] for d in gone) +
                      ". When many stop at once, the cause is usually shared: the Zigbee stick, ZHA, or a router device "
                      "they reach the network through.",
                      "zigbee_offline")
            self._listen("stick")
        else:
            for d in gone:
                self.emit("warning", f"Zigbee device {d['name']} stopped responding",
                          "ZHA has not heard from it for a while. Check its battery or power, and that a router is near it.",
                          "zigbee_offline")
        if len(back) >= MANY:
            self.emit("notice", f"{len(back)} Zigbee devices respond again", ", ".join(d["name"] for d in back), "zigbee_offline")
        else:
            for d in back:
                self.emit("notice", f"Zigbee device {d['name']} responds again", "", "zigbee_offline")
        if gone or back:
            self._keep()

    async def _watch_entities(self, ids):
        await self.link.unsubscribe(self.ent_sub)
        self.ent_sub, self.ent_ids = None, ids
        if not ids:
            return
        self.ent_sub, _ = await self.link.call({"type": "subscribe_entities", "entity_ids": list(ids)},
                                               on_event=self._entity_event)

    def _entity_event(self, ev):
        now = time.time()
        coord = next((i for i, d in self.devices.items() if d["coordinator"]), "-")
        got = []
        for eid, v in (ev.get("a") or {}).items():
            self.ent_state[eid] = {"s": v.get("s"), "a": v.get("a") or {}, "t": float(v.get("lc") or now)}
            got.append(eid)
        for eid, v in (ev.get("c") or {}).items():
            cur = self.ent_state.setdefault(eid, {"s": None, "a": {}, "t": 0})
            plus = v.get("+") or {}
            if self.ent_dev.get(eid) != coord and plus.get("s") not in ("unavailable", "unknown"):
                self.heard_ts = now  # a device was heard (the stick's own counters and lost devices do not count)
            if "a" in plus:
                cur["a"] = {**cur["a"], **plus["a"]}
            if "s" in plus:
                cur["s"], cur["t"] = plus["s"], now
                got.append(eid)
        for eid in got:
            st = self.ent_state[eid]
            if self.ent_dev.get(eid) != coord:
                self._value(eid, st["s"], st["t"])
                continue
            n = zbwatch.counter_of(eid)
            v = zbwatch.number(st["s"]) if n else None
            if v is not None:
                self.counters.feed({n: int(v)}, now)
        if self.no_history and not self.history_task:
            self.history_task = asyncio.ensure_future(self._load_history())
        for eid in ev.get("r") or []:
            self.ent_state.pop(eid, None)
            self.values_w.t.pop(eid, None)
            self.no_history.discard(eid)

    def battery(self, ieee) -> int | None:
        for e in self.devices.get(ieee, {}).get("entities", []):
            st = self.ent_state.get(e)
            if st and st["a"].get("device_class") == "battery" and st["a"].get("unit_of_measurement") == "%":
                try:
                    return round(float(st["s"]))
                except (TypeError, ValueError):
                    return None
        return None

    def values(self, ieee) -> tuple[int, int]:
        """(entities with a value, entities in all) for a device."""
        ents = self.devices.get(ieee, {}).get("entities", [])
        good = sum(1 for e in ents if (self.ent_state.get(e) or {}).get("s") not in (None, "unavailable", "unknown"))
        return good, len(ents)

    # ---------- log ----------
    def add_log(self, level, who, text, raw, ieee="", kind="", ts=None):
        ts = ts or time.time()
        key = f"{ieee or who}|{level}|{kind or text}"
        g = self.log.pop(key, None)
        if g and ts - g["last"] < 3600:
            g["count"] += 1
            g["last"] = ts
            g["raw"] = raw or g["raw"]
        else:
            g = {"level": level, "who": who, "ieee": ieee, "text": text, "raw": raw, "first": ts, "last": ts, "count": 1}
        self.log[key] = g
        while len(self.log) > 200:
            self.log.popitem(last=False)

    def _who(self, text):
        m = IEEE_RX.search(text)
        if m and m.group(0).lower() in self.devices:
            return self.devices[m.group(0).lower()]["name"], m.group(0).lower()
        for nm in NWK_RX.findall(text):
            n = int(nm, 16)
            for d in self.devices.values():
                if d["nwk"] in (n, f"0x{nm.upper()}", f"0x{nm.lower()}", str(n)):
                    return d["name"], d["ieee"]
            ieee = self.nwk_ieee.get(n)  # the address it had before it joined again
            if ieee in self.devices:
                return self.devices[ieee]["name"], ieee
        return "", ""

    def _log_event(self, ev, quiet=False):
        d = ev.get("data") or {}
        name = d.get("name") or ""
        if not name.startswith(ZIGBEE_LOGGERS):
            return
        msgs = d.get("message") or [""]
        text = redact(" ".join(msgs) if isinstance(msgs, list) else msgs)
        lvl = str(d.get("level") or "").upper()
        level = {"WARNING": "warning", "ERROR": "error", "CRITICAL": "error"}.get(lvl, "unknown")
        who, ieee = self._who(text)
        kind, plain = "", ""
        for rx, k, t in KNOWN:
            if re.search(rx, text, re.I):
                kind, plain = k, t
                break
        why = zbwatch.reset_text(text + "\n" + str(d.get("exception") or ""))
        if why:
            kind, plain = "radio", why
            self.stick_event(why, True, ts=parse_time(d.get("timestamp")))
        r = self.reconf
        if kind == "reinterview" and r and time.time() - r["start"] < 300 and ieee in ("", r["ieee"]):
            r["failed"] = True  # the check got no answer: say so in the check, not "0 bindings"
            if not ieee:
                who, ieee = (self.devices.get(r["ieee"]) or {}).get("name") or r["ieee"], r["ieee"]
        raw = f"{lvl or '?'} {name}\n{text}" + (f"\n{redact(d.get('exception'))[:2000]}" if d.get("exception") else "")
        self.add_log(level, who or "Zigbee", plain or "Unknown message", raw, ieee=ieee, kind=kind or text[:80],
                     ts=parse_time(d.get("timestamp")))
        if kind == "radio" and not why and level == "error" and not quiet and time.time() - self.radio_told > 3600:
            self.radio_told = time.time()
            self.emit("warning", "Problem with the Zigbee stick",
                      "ZHA reports trouble with the Zigbee stick itself. If it keeps happening: check that it is plugged in, "
                      "preferably on a USB extension cable away from the computer and USB 3 ports. The Zigbee log in "
                      "NetMaster shows the details.", "zigbee_zha")
        if not quiet:
            self.changed()

    # ---------- pairing ----------
    async def start_pairing(self, seconds: int = 254, via: str = ""):
        """Open the network for new devices: through every router, or only through one device (the stick or a router)."""
        if self.state != "ready":
            raise RuntimeError(self.error or "ZHA is not ready")
        via = (via or "").lower()
        if via and via not in self.devices:
            raise RuntimeError("ZHA does not know that device")
        await self.end_pairing(quiet=True)
        await self.end_watch()
        self.pair = {"open": True, "start": time.time(), "until": time.time() + seconds, "sub": None, "ended": "",
                     "via": via, "heard": [], "joined": 0}
        msg = {"type": "zha/devices/permit", "duration": int(seconds)}
        if via:
            msg["ieee"] = via
        sub, _ = await self.link.call(msg, on_event=self._pair_event)
        self.pair["sub"] = sub
        self.changed()

    async def end_pairing(self, quiet=False, reason="stopped"):
        p = self.pair
        if not p or not p.get("open"):
            return
        p["open"], p["ended"] = False, reason
        if self.link.up:
            try:  # close the network now, then end both subscriptions (that also ends debug logging)
                sub0, _ = await self.link.call({"type": "zha/devices/permit", "duration": 0}, on_event=lambda e: None)
                await self.link.unsubscribe(sub0)
            except Exception:
                pass
            await self.link.unsubscribe(p.get("sub"))
            self._refresh_soon(1)
        if not quiet:
            self.changed()

    def _pair_event(self, ev):
        t = (ev or {}).get("type")
        if t == "log_output":
            self._pair_log((ev or {}).get("log_entry") or {})
            return
        info = (ev or {}).get(DEVICE_INFO) or {}
        ieee = str(info.get("ieee") or "").lower()
        if t == "device_left":
            left = str((ev or {}).get("ieee") or ieee).lower()
            self.life[left] = {"left": time.time()}
            if self.pair:
                self._pair_heard("left", left)
            return
        if t not in (MSG_JOINED, MSG_RAW_INIT, MSG_FULL_INIT) or not ieee:
            return  # group messages: not used
        now = time.time()
        if self.pair:
            self.pair["joined"] = self.pair.get("joined", 0) + (t == MSG_JOINED)
        j = self.joins.get(ieee)
        if not j or j["result"] not in ("running",):
            known = ieee in self.devices
            j = {"ieee": ieee, "known": known, "name": self.devices.get(ieee, {}).get("name") or "", "model": "",
                 "manuf": "", "steps": {}, "result": "running", "why": "", "status": "", "battery": None}
            r = self.reconf
            # it woke up after a check that got no answer, and now joins again: the same device, not a new problem
            j["after_check"] = bool(r and r["ieee"] == ieee and r.get("failed") and now - r["start"] < 900)
            if ieee in self.removed:
                j["was_removed"], j["name"] = True, j["name"] or self.removed[ieee]["name"]
            self.joins[ieee] = j
            while len(self.joins) > 12:
                self.joins.popitem(last=False)
        self.joins.move_to_end(ieee)
        j["status"] = info.get(PAIRING_STATUS) or j["status"]
        if info.get("nwk") is not None:
            try:
                j["nwk"] = int(str(info["nwk"]), 0)
            except ValueError:
                pass
        if info.get("model"):
            j["model"], j["manuf"] = info.get("model"), info.get("manufacturer") or ""
        if info.get("user_given_name") or info.get("name"):
            j["name"] = info.get("user_given_name") or info.get("name")
        if info.get("power_source"):
            j["battery"] = "Mains" not in str(info["power_source"])
        if t == MSG_JOINED:
            if "found" not in j["steps"]:
                self._refresh_soon()  # ZHA lists a device as soon as it has joined
            j["steps"].setdefault("found", now)
        elif t == MSG_RAW_INIT:
            j["steps"].setdefault("found", now)
            j["steps"]["interview"] = now
            nd = ((info.get("signature") or {}).get("node_descriptor")) or {}
            if isinstance(nd, dict) and "mac_capability_flags" in nd:
                j["battery"] = not (int(nd.get("mac_capability_flags") or 0) & 0x04)
        elif t == MSG_FULL_INIT:
            j["steps"].setdefault("found", now)
            j["steps"].setdefault("interview", now)
            j["steps"]["configured"] = now
            if j["status"] in ("INITIALIZED", "CONFIGURED", ""):
                j["result"] = "checking"
                j["done"] = now
            asyncio.ensure_future(self._after_join(ieee))
        self.changed()

    def _pair_log(self, e: dict):
        """ZHA's detailed log while the network is open or a device is being checked. Only lines NetMaster can say in
        plain words are kept, plus every warning and error; debug lines may hold keys, so nothing with a key is kept."""
        name = str(e.get("name") or "")
        if not name.startswith(ZIGBEE_LOGGERS):
            return
        msgs = e.get("message") or [""]
        text = " ".join(msgs) if isinstance(msgs, list) else str(msgs)
        said = zbwatch.stick_line(text)
        if said:
            return self._stick_said(*said, f"{name}\n{text}")
        if re.search(r"trustCenterJoinHandler|TCDevInd", text):
            return self._tc_join(text, name)  # its policy names hold the word "key", but never a key
        if re.search(r"key", text, re.I):
            return
        lvl = str(e.get("level") or "").upper()
        self._life(text)
        plain, kind = "", ""
        for rx, t in STEPS_RX:
            if re.search(rx, text, re.I):
                plain, kind = t, "step"
                break
        if not plain and lvl in ("WARNING", "ERROR", "CRITICAL"):
            for rx, k, t in KNOWN:
                if re.search(rx, text, re.I):
                    plain, kind = t, k
                    break
            plain = plain or "Unknown message"
        if not plain:
            return
        who, ieee = self._who(text)
        m = NWK_RX.search(text)
        nwk = int(m.group(1), 16) if m else None
        if not ieee:  # a device that is joining: ZHA does not list it yet
            m2 = IEEE_RX.search(text)
            j = self.joins.get(m2.group(0).lower()) if m2 else None
            j = j or next((j for j in self.joins.values() if j.get("nwk") == nwk and nwk is not None), None)
            if j:
                who, ieee = j["name"] or f"{j['manuf']} {j['model']}".strip(), j["ieee"]
            elif m2:
                ieee = m2.group(0).lower()
        if not who:
            who = f"new device 0x{nwk:04x}" if nwk is not None else "Zigbee"
        now = time.time()
        if kind == "step" and not ieee and nwk is None:
            return
        self.live.append({"ts": now, "who": who, "ieee": ieee, "text": plain, "level": lvl.lower() or "info",
                          "raw": redact(f"{lvl} {name}\n{text}")[:600]})
        j = self.joins.get(ieee)
        if j and j["result"] == "running":
            j["last"], j["now"] = now, plain  # still moving: it is not stuck
        if self.pair and self.pair.get("open"):
            if re.search(r"^Unknown device", text):
                self._pair_heard("unknown", ieee, f"0x{nwk:04x}" if nwk is not None else "")
            elif re.search(r"Couldn't open .* for joining", text):
                self._pair_heard("noopen", ieee)
            elif re.search(r"left the network", text):
                self._pair_heard("left", ieee)
        self.changed()

    def _life(self, text: str):
        """Left, joined again, set up: whether ZHA sets up the reporting of a device that comes back."""
        m = re.search(r"^Device 0x[0-9a-f]{4} \(((?:[0-9a-f]{2}:){7}[0-9a-f]{2})\) (joined|left) the network", text, re.I)
        if m:
            ieee = m.group(1).lower()
            if m.group(2).lower() == "left":
                self.life[ieee] = {"left": time.time()}
            else:
                self.life.setdefault(ieee, {})["joined"] = time.time()
        elif text.rstrip().endswith(": started configuration"):
            m = NWK_RX.search(text)
            nwk = int(m.group(1), 16) if m else -1
            ieee = next((i for i, j in self.joins.items() if j.get("nwk") == nwk), "") or self.nwk_ieee.get(nwk, "")
            if ieee:
                self.life.setdefault(ieee, {})["conf"] = time.time()
                self._set_up(ieee)

    def _tc_join(self, text: str, logger: str):
        """The stick's own word that a device is joining, the first thing the stick says (bellows: trustCenterJoinHandler,
        zigpy-znp: TCDevInd): who it is, through which router, and whether the stick let it in."""
        if "DEVICE_LEFT" in text:
            return
        m = IEEE_RX.search(text)
        ieee = m.group(0).lower() if m else ""
        nwks = [int(x, 16) for x in NWK_RX.findall(text)]
        if not ieee and not nwks:
            return
        nwk = nwks[0] if nwks else None
        parent = nwks[-1] if len(nwks) > 1 else None
        p_ieee = self.nwk_ieee.get(parent) if parent is not None else None
        pd = self.devices.get(p_ieee or "") or {}
        if parent == 0:
            p_ieee = next((i for i, x in self.devices.items() if x["coordinator"]), "")
        if ieee and p_ieee and p_ieee != ieee and "DENY" not in text:
            self.via[ieee] = {"at": p_ieee, "ts": time.time()}
            if ieee in self.devices:
                self.devices[ieee]["parent"] = p_ieee
            self._keep()
        if "DENY" in text:
            plain, lvl = "the stick did not let it in: the network was not open where it tried to join", "warning"
            if self.pair:
                self._pair_heard("denied", ieee, f"0x{nwk:04x}" if nwk is not None else "")
        elif parent == 0 or pd.get("coordinator"):
            plain, lvl = "it is joining directly through the stick", "info"
        elif pd.get("name"):
            plain, lvl = f"it is joining through {pd['name']}", "info"
        else:
            plain, lvl = "it is joining", "info"
        if "REJOIN" in text and "DENY" not in text:
            plain = plain.replace("it is joining", "it is joining again", 1)
        d = self.devices.get(ieee) or {}
        who = d.get("name") or (f"new device 0x{nwk:04x}" if nwk is not None else "new device")
        self.live.append({"ts": time.time(), "who": who, "ieee": ieee, "text": plain, "level": lvl,
                          "raw": redact(f"DEBUG {logger}\n{text}")[:600]})
        if self.pair:
            self.pair["knock"] = time.time()  # something reached the stick
        self.changed()

    async def watch_log(self, why: str, seconds: int = 120):
        """See ZHA's detailed lines for a while. Home Assistant only sends them to a pairing subscription, so this opens
        one that lets nothing join: 0 seconds, on the stick only (no message goes out to the network)."""
        now = time.time()
        if self.pair and self.pair.get("open"):
            return  # the pairing already brings them
        if self.watch:
            self.watch["until"] = max(self.watch["until"], now + seconds)
            return
        coord = next((i for i, d in self.devices.items() if d["coordinator"]), "")
        if not coord or not self.link.up:
            return
        self.watch = {"until": now + seconds, "why": why, "sub": None}
        try:
            sub, _ = await self.link.call({"type": "zha/devices/permit", "duration": 0, "ieee": coord},
                                          on_event=self._pair_event)
            if self.watch:
                self.watch["sub"] = sub
            else:
                await self.link.unsubscribe(sub)
        except Exception:
            self.watch = None

    async def end_watch(self):
        w, self.watch = self.watch, None
        if w and w.get("sub") and self.link.up:
            await self.link.unsubscribe(w["sub"])

    def _pair_heard(self, kind: str, ieee: str, nwk: str = ""):
        p = self.pair
        if not p:
            return
        h = p.setdefault("heard", [])
        if any(x["kind"] == kind and x["ieee"] == ieee and x["nwk"] == nwk for x in h):
            return
        h.append({"kind": kind, "ieee": ieee, "nwk": nwk, "ts": time.time(),
                  "name": (self.devices.get(ieee) or {}).get("name") or (self.removed.get(ieee) or {}).get("name") or ""})
        del h[:-10]
        self.changed()

    # ---------- removing a device ----------
    async def remove(self, ieee: str) -> str:
        """Remove a device from ZHA (and so from Home Assistant). ZHA also tells the device to leave, if it hears it."""
        if self.state != "ready":
            raise RuntimeError(self.error or "ZHA is not ready")
        d = self.devices.get(ieee)
        if not d or d["coordinator"]:
            raise RuntimeError("ZHA does not know that device")
        await self.link.call({"type": "call_service", "domain": "zha", "service": "remove",
                              "service_data": {"ieee": ieee}}, timeout=60)
        self.removed[ieee] = {"name": d["name"], "ts": time.time()}
        while len(self.removed) > 50:
            self.removed.pop(next(iter(self.removed)))
        self.add_log("info", d["name"], "removed from ZHA by NetMaster", "", ieee=ieee, kind="removed")
        self.offline_told.discard(ieee)
        self.devices.pop(ieee, None)
        self._refresh_soon(2)
        self.changed()
        return d["name"]

    async def _after_join(self, ieee=None, delay=3):
        try:
            await asyncio.sleep(delay)
            await self.refresh_devices()
        except Exception:
            pass
        self.changed()

    def _refresh_soon(self, delay=3):
        """Reload the device list shortly, so the Zigbee devices box shows what just happened."""
        if self.link.up:
            asyncio.ensure_future(self._after_join(delay=delay))

    def step_limit(self, j) -> float:
        base = max(20.0, float(self.settings.get("pair_step_s") or 60))
        return base * (2 if j.get("battery") else 1)

    async def _tick(self):
        now = time.time()
        p = self.pair
        if p and p.get("open") and now >= p["until"]:
            await self.end_pairing(reason="time")
        for j in self.joins.values():
            if j["result"] == "running":
                last = max(list(j["steps"].values()) + [j.get("last") or 0])
                if now - last > self.step_limit(j):
                    j["result"] = "stuck"
                    self.changed()
            elif j["result"] == "checking" and now - j.get("done", now) > 180:
                j["result"] = "done"  # the checks keep showing what they found
                self.changed()
        if self.watch and now > self.watch["until"]:
            await self.end_watch()
        if self.reconf and self.reconf.get("running") and now - self.reconf["start"] > 120:
            self.reconf["running"] = False
            await self.link.unsubscribe(self.reconf.get("sub"))
            self.changed()
        if self.state == "ready" and now - self.stick_ts > 6 * 3600:  # a channel change or new firmware
            await self._load_stick()
        if self.state == "ready" and now - self.devices_ts > 300:
            before = {k: v["available"] for k, v in self.devices.items()}
            try:
                await self.refresh_devices()
            except HAError as e:  # ZHA is restarting: the config entry message says so, try again later
                self.devices_ts, self.error = now, str(e)[:300]
            if {k: v["available"] for k, v in self.devices.items()} != before:
                self.changed()

    # ---------- checking one device ----------
    async def reconfigure(self, ieee: str):
        if self.state != "ready":
            raise RuntimeError(self.error or "ZHA is not ready")
        if self.reconf and self.reconf.get("running"):
            raise RuntimeError("Another device is being checked. Wait until it is done.")
        if ieee not in self.devices:
            raise RuntimeError("ZHA does not know that device")
        self.reconf = {"ieee": ieee, "start": time.time(), "running": True, "binds": [], "reports": [], "done": False}
        await self.watch_log("check", 150)  # first, so the first question to the device is seen
        sub, _ = await self.link.call({"type": "zha/devices/reconfigure", "ieee": ieee}, on_event=self._reconf_event)
        self.reconf["sub"] = sub
        self.changed()

    def _reconf_event(self, ev):
        r = self.reconf
        if not r:
            return
        t = (ev or {}).get("type")
        data = (ev or {}).get("zha_channel_msg_data") or {}
        if t == "zha_channel_bind":
            r["binds"].append((data.get("cluster_name") or str(data.get("cluster_id")), bool(data.get("success"))))
        elif t == "zha_channel_configure_reporting":
            attrs = data.get("attributes") or {}
            bad = [k for k, v in attrs.items() if isinstance(v, dict) and str(v.get("status", "SUCCESS")).upper() != "SUCCESS"]
            r["reports"].append((data.get("cluster_name") or str(data.get("cluster_id")), len(attrs), bad))
        elif t == "zha_channel_cfg_done":
            r["done"], r["running"] = True, False
            if r["binds"] and all(ok for _, ok in r["binds"]) and not any(bad for _, _, bad in r["reports"]):
                self._set_up(r["ieee"])
                self.values_w.set_up_again(self.moving(r["ieee"]), time.time())
                self.still.pop(r["ieee"], None)
                self.stuck_told.discard(r["ieee"])
                self._keep()
            asyncio.ensure_future(self.link.unsubscribe(r.get("sub")))
            self._refresh_soon(1)
        self.changed()


def _n(n: int, one: str, many: str) -> str:
    return one if n == 1 else many.format(n)


def basic_endpoint(d: dict) -> int | None:
    """The first endpoint with the Basic cluster (0x0000), from ZHA's device signature."""
    eps = ((d.get("signature") or {}).get("endpoints")) or {}
    for k in sorted(eps, key=lambda x: int(x) if str(x).isdigit() else 999):
        cl = (eps[k] or {}).get("input_clusters") or []
        if any((int(c, 16) if isinstance(c, str) else int(c)) == 0 for c in cl):
            return int(k)
    return None


def radio_of(lib: str) -> str:
    return LIB_RADIO.get(str(lib).split("@")[0], "")


def net_key(net: dict) -> str:
    return "/".join(str(x) for x in (net.get("pan_id"), radio_of(net.get("source") or ""), net.get("channel"), net.get("nwk_update_id")))


def see_net(nets: dict, key: str, ts: float):
    a, b = nets.get(key) or (ts, ts)
    nets[key] = [min(a, ts), max(b, ts)]


def exact(c: dict) -> bool:
    """Is it known within half a day when this change happened?"""
    return c["ts"] - c["from"] <= 12 * 3600


def network_changes(backups: list, nets: dict | None = None) -> list[dict]:
    """A new stick (other radio library or coordinator) or another channel, between ZHA's backups, oldest first. It
    happened between "from" (the old settings last seen) and "ts" (the new ones first seen)."""
    nets = {} if nets is None else nets
    rows = []
    for b in backups or []:
        net = b.get("network_info") or {}
        try:
            ts = datetime.fromisoformat(str(b.get("backup_time"))).timestamp()
        except ValueError:
            continue
        key = net_key(net)
        see_net(nets, key, ts)
        rows.append({"key": key, "radio": radio_of(net.get("source") or ""), "channel": net.get("channel"), "pan": net.get("pan_id")})
    rows = sorted({r["key"]: r for r in rows}.values(), key=lambda r: nets[r["key"]])
    out, last = [], {}
    for b in rows:  # each backup against the one before it of the same network (PAN ID); others are other networks
        a, last[b["pan"]] = last.get(b["pan"]), b
        if not a:
            continue
        t = {"key": b["key"], "ts": nets[b["key"]][0], "from": min(nets[a["key"]][1], nets[b["key"]][0])}
        if b["radio"] != a["radio"] and a["radio"] and b["radio"]:
            out.append({**t, "kind": "stick", "old": a["radio"], "new": b["radio"],
                        "ch_old": a["channel"], "ch_new": b["channel"]})
        elif b["channel"] != a["channel"]:
            out.append({**t, "kind": "channel", "old": a["channel"], "new": b["channel"]})
    return out
