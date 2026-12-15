"""Home Assistant through MQTT discovery.

What shows up in Home Assistant:
  NetMaster (one device)
    event.netmaster_security_alert   every security alert, with a fixed event_type (see KINDS) and attributes:
                                     message, title, detail, severity, device_name, ip, mac, vendor, host_name,
                                     known_device, online, connection, ssid, ... plus port/service, program/path/
                                     remote_ip etc. for the types that have them
    sensor.netmaster_last_security_alert  the latest alert as readable text, with the same attributes
    sensor.netmaster_unknown_devices how many devices are not marked as known, with the list as an attribute
    device triggers                  one per alert type, for the automation editor ("NetMaster: ARP spoofing")
  Every device you pick in NetMaster ("Show in Home Assistant")
    device_tracker.<name>            home / not_home, with IP, MAC, vendor, connection and top 3 sites
    switch.<name>_internet           on = has internet, off = paused (only when a router module can pause)
    sensor.<name>_ip_address         the current IP (diagnostic)
    sensors with history (see METRICS): speed, data used today, Wi-Fi signal and connection, open ports,
                                     response time and packet loss. Some start disabled: turn on what you
                                     want to keep on the device's page in Home Assistant (Entities)
Measured every interval_s seconds, but each value has its own topic and is only sent when it changed
(numbers: by more than DEADBAND), so Home Assistant stores as little as possible.
Devices are linked by MAC, so they join a device Home Assistant already knows from another integration.
"""
from __future__ import annotations

import asyncio
import json
import re
import secrets
import time

from netmaster.sdk import ModuleBase

# Alert type -> name in the automation editor. Keep the ids stable: automations depend on them.
KINDS = {
    "arp_spoofing": "ARP spoofing (router MAC changed)",
    "mac_flapping": "IP address keeps changing MAC",
    "new_device": "New unknown device",
    "rogue_dhcp": "Unknown DHCP server",
    "dns_tampered": "Tampered DNS answers",
    "dns_redirects_nx": "Router DNS redirects unknown names",
    "dns_servers_changed": "Server DNS servers changed",
    "new_open_port": "New open port on a device",
    "risky_services": "Risky services in the network",
    "internet_exposed_port": "New port visible from the internet",
    "vulnerability": "Known vulnerabilities on the public IP",
    "heavy_upload": "Heavy upload from a device",
    "night_activity": "Device active at night",
    "new_server_program": "New program on the server uses the internet",
    "unknown_log_source": "Logs from an unknown source",
    "router_threat": "Security alert from the router",
    "router_dos": "Attack blocked by the router",
    "router_login_fail": "Failed login to the router",
    "router_login_ok": "Someone logged in to the router",
    "router_remote_mgmt": "Router remote management turned on",
    "router_portfwd": "Port opened on the router",
    "other": "Other security alert",
    "test": "Test alert (sent with the Send test alert button)",
}
ONLINE_S = 600          # same limit as "online" in NetMaster
TOP_EVERY_S = 300       # top sites change slowly
USAGE_EVERY_S = 300     # data used today is read from the database this often
PING_WINDOW_S = 300     # response time and packet loss over the last 5 minutes
PORTS_EVERY_S = 300     # devices shared with Home Assistant get their ports checked this often (others: every 6 h)

# Only real changes are sent: a measurement is sent again when it moved at least this much (absolute, relative).
# Anything else (text, on/off, unknown <-> known) is sent as soon as it differs.
DEADBAND = {"download": (0.2, 0.10), "upload": (0.2, 0.10), "data_today": (10, 0.0), "signal": (3, 0.0),
            "response_time": (2, 0.20), "packet_loss": (5, 0.0)}

# Measurements per device, one topic each. Home Assistant stores history for every enabled entity; the user
# turns entities on or off on the device's page. (id, platform, name, enabled by default, extra discovery
# fields). Keep the ids stable.
METRICS = [
    ("download", "sensor", "Download", True, {"device_class": "data_rate", "unit_of_measurement": "Mbit/s",
                                             "state_class": "measurement", "suggested_display_precision": 1}),
    ("upload", "sensor", "Upload", True, {"device_class": "data_rate", "unit_of_measurement": "Mbit/s",
                                         "state_class": "measurement", "suggested_display_precision": 1}),
    ("data_today", "sensor", "Data used today", True, {"device_class": "data_size", "unit_of_measurement": "MB",
                                                      "state_class": "total_increasing", "suggested_display_precision": 0}),
    ("signal", "sensor", "Wi-Fi signal", True, {"device_class": "signal_strength", "unit_of_measurement": "dBm",
                                               "state_class": "measurement"}),
    ("connection", "sensor", "Connection", True, {"icon": "mdi:access-point-network"}),
    ("open_ports", "sensor", "Open ports", True, {"state_class": "measurement", "icon": "mdi:lan-pending",
                                                 "unit_of_measurement": "ports"}),
    ("risky_port", "binary_sensor", "Risky port open", True, {"device_class": "problem"}),
    ("response_time", "sensor", "Response time", True, {"device_class": "duration", "unit_of_measurement": "ms",
                                                       "state_class": "measurement", "suggested_display_precision": 0}),
    ("packet_loss", "sensor", "Packet loss", True, {"unit_of_measurement": "%", "state_class": "measurement",
                                                   "icon": "mdi:lan-disconnect", "suggested_display_precision": 0}),
    ("wifi_network", "sensor", "Wi-Fi network", False, {"icon": "mdi:wifi"}),
    ("online", "binary_sensor", "Online", False, {"device_class": "connectivity"}),
    ("top_site", "sensor", "Most visited site", False, {"icon": "mdi:web"}),
    ("last_seen", "sensor", "Last seen", False, {"device_class": "timestamp", "entity_category": "diagnostic"}),
]
CONN = {"WIRED": "Wired", "HOST_2G": "Wi-Fi 2.4 GHz", "HOST_5G": "Wi-Fi 5 GHz", "HOST_6G": "Wi-Fi 6 GHz",
        "GUEST_2G": "Guest Wi-Fi 2.4 GHz", "GUEST_5G": "Guest Wi-Fi 5 GHz", "GUEST_6G": "Guest Wi-Fi 6 GHz",
        "IOT_2G": "IoT Wi-Fi 2.4 GHz", "IOT_5G": "IoT Wi-Fi 5 GHz", "IOT_6G": "IoT Wi-Fi 6 GHz"}


def _conn(v) -> str | None:
    if not v:
        return None
    v = str(v).split(".")[-1].upper()
    return CONN.get(v, v.replace("_", " ").title())
MAC_RX = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
IP_RX = re.compile(r"^\d+\.\d+\.\d+\.\d+$")


def _iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(ts)) if ts else None


class Module(ModuleBase):
    def __init__(self, ctx, settings, meta):
        super().__init__(ctx, settings, meta)
        s = settings
        self.host = (s.get("host") or "").strip()
        self.port = int(float(s.get("port") or 1883))
        self.disc = (s.get("discovery_prefix") or "homeassistant").strip().strip("/")
        self.pre = (s.get("topic_prefix") or "netmaster").strip().strip("/")
        self.interval = max(5.0, float(s.get("interval_s") or 10))
        node_file = ctx.data_dir / "node_id"
        if not node_file.exists():
            node_file.write_text("nm_" + secrets.token_hex(3), "utf-8")
        self.node = node_file.read_text("utf-8").strip()  # keeps ids unique if you run two NetMasters
        self.client = None
        self.loop: asyncio.AbstractEventLoop | None = None
        self.connected = False
        self.refused: str | None = None
        self.resend = asyncio.Event()   # (re)connected or Home Assistant restarted: send everything again
        self.sent: dict[str, str] = {}  # topic -> last payload, so unchanged states are not resent
        self.shared: set[str] = set()   # MACs with entities in Home Assistant
        self.switches: set[str] = set()
        self.top: dict[str, tuple[float, list]] = {}
        self.usage: tuple[float, float, dict] = (0.0, 0.0, {})  # (read at, midnight, {mac: [down, up] bytes})
        self.round: dict = {}  # per round: open ports and ping results from NetMaster's status
        self.pings: dict[str, list] = {}  # mac -> [(time, response ms or None = no answer)] for PING_WINDOW_S
        self.ports: dict[str, tuple[float, str, list[int]]] = {}  # mac -> (checked at, ip, open ports)
        self.values: dict[str, object] = {}  # topic -> last value sent, for the deadband
        self.alerts = 0

    # ---------- MQTT ----------
    def _connect(self):
        import paho.mqtt.client as mqtt
        c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"netmaster-{self.node}")
        if self.settings.get("username"):
            c.username_pw_set(self.settings["username"], self.settings.get("password") or None)
        if self.settings.get("tls"):
            c.tls_set()
        c.will_set(f"{self.pre}/status", "offline", qos=1, retain=True)
        c.reconnect_delay_set(2, 60)
        c.on_connect = self._on_connect
        c.on_disconnect = self._on_disconnect
        c.on_message = self._on_message
        c.connect_async(self.host, self.port, keepalive=60)
        c.loop_start()
        self.client = c

    def _on_connect(self, client, userdata, flags, rc, props=None):
        if rc.is_failure:
            self.connected = False
            if str(rc) in ("Not authorized", "Bad user name or password"):
                self.refused = ("The broker refused the username or password. Check them in the module settings "
                                "(with the Mosquitto add-on: a Home Assistant user, or a login in the add-on's settings).")
            else:
                self.refused = f"The broker refused the connection: {rc}"
            self.last_error = self.refused
            return
        self.refused = None
        self.connected = True
        client.publish(f"{self.pre}/status", "online", qos=1, retain=True)
        client.subscribe([(f"{self.pre}/device/+/internet/set", 1), (f"{self.disc}/status", 1)])
        self.loop.call_soon_threadsafe(self.resend.set)

    def _on_disconnect(self, client, userdata, flags, rc, props=None):
        self.connected = False
        if self.refused:  # keep the real reason, not the "connection closed" that follows it
            self.last_error = self.refused
        elif rc.is_failure:
            self.last_error = f"Lost the connection to the broker ({rc}), reconnecting"

    def _on_message(self, client, userdata, msg):
        payload = msg.payload.decode("utf-8", "replace").strip()
        if msg.topic == f"{self.disc}/status":
            if payload == "online":  # Home Assistant restarted and forgot non-retained state
                self.loop.call_soon_threadsafe(self.resend.set)
            return
        m = re.fullmatch(re.escape(self.pre) + r"/device/([0-9a-f]{12})/internet/set", msg.topic)
        if m and payload in ("ON", "OFF"):
            asyncio.run_coroutine_threadsafe(self._set_internet(m.group(1), payload == "ON"), self.loop)

    def _pub(self, topic: str, payload, retain: bool = True, force: bool = False) -> None:
        if not isinstance(payload, str):
            payload = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        if not force and self.sent.get(topic) == payload:
            return
        if self.client and self.connected:
            self.client.publish(topic, payload, qos=1, retain=retain)
            self.sent[topic] = payload

    # ---------- discovery ----------
    @staticmethod
    def _id(mac: str) -> str:
        return mac.replace(":", "")

    def _hub_device(self) -> dict:
        return {"identifiers": [f"netmaster_{self.node}"], "name": "NetMaster", "manufacturer": "NetMaster",
                "model": "Network monitor"}

    def _base(self, uid: str, name: str | None, device: dict, **extra) -> dict:
        # name None = the entity is named after its device (has_entity_name), e.g. "Anna's iPhone".
        return {"unique_id": uid, "name": name, "device": device, "availability_topic": f"{self.pre}/status", **extra}

    def _discover_hub(self) -> None:
        dev = self._hub_device()
        n = self.node
        ev = self._base(f"{n}_security_alert", "Security alert", dev, state_topic=f"{self.pre}/security/alert",
                        event_types=list(KINDS), icon="mdi:shield-alert")
        self._pub(f"{self.disc}/event/{n}/security_alert/config", ev, force=True)
        un = self._base(f"{n}_unknown_devices", "Unknown devices", dev, state_topic=f"{self.pre}/unknown_devices",
                        value_template="{{ value_json.count }}",
                        json_attributes_topic=f"{self.pre}/unknown_devices",
                        json_attributes_template="{{ {'devices': value_json.devices} | tojson }}",
                        state_class="measurement", unit_of_measurement="devices", icon="mdi:help-network")
        self._pub(f"{self.disc}/sensor/{n}/unknown_devices/config", un, force=True)
        last = self._base(f"{n}_last_security_alert", "Last security alert", dev,
                          state_topic=f"{self.pre}/security/last", value_template="{{ value_json.message[:255] }}",
                          json_attributes_topic=f"{self.pre}/security/last", icon="mdi:shield-alert-outline")
        self._pub(f"{self.disc}/sensor/{n}/last_security_alert/config", last, force=True)
        for kind, label in KINDS.items():
            self._pub(f"{self.disc}/device_automation/{n}/{kind}/config", {
                "automation_type": "trigger", "topic": f"{self.pre}/security/{kind}",
                "type": "security_alert", "subtype": label, "device": dev}, force=True)

    def _device_info(self, mac: str, d: dict) -> dict:
        info = {"identifiers": [f"netmaster_{self.node}_{self._id(mac)}"], "connections": [["mac", mac]],
                "name": self._name(mac, d), "via_device": f"netmaster_{self.node}"}
        if d.get("vendor"):
            info["manufacturer"] = d["vendor"]
        return info

    @staticmethod
    def _name(mac: str, d: dict) -> str:
        return d.get("name") or d.get("hostname") or d.get("vendor") or mac

    def _discover_device(self, mac: str, d: dict, with_switch: bool) -> None:
        i, n, dev = self._id(mac), self.node, self._device_info(mac, d)
        base = f"{self.pre}/device/{i}"
        self._pub(f"{self.disc}/device_tracker/{n}/{i}/config",
                  self._base(f"{n}_{i}_tracker", None, dev, state_topic=f"{base}/state",
                             json_attributes_topic=f"{base}/attributes", payload_home="home",
                             payload_not_home="not_home", source_type="router", icon="mdi:lan-connect"))
        self._pub(f"{self.disc}/sensor/{n}/{i}_ip/config",
                  self._base(f"{n}_{i}_ip", "IP address", dev, state_topic=f"{base}/ip",
                             entity_category="diagnostic", icon="mdi:ip-network"))
        topic = f"{self.disc}/switch/{n}/{i}_internet/config"
        if with_switch:
            self._pub(topic, self._base(f"{n}_{i}_internet", "Internet", dev, state_topic=f"{base}/internet",
                                        command_topic=f"{base}/internet/set", icon="mdi:web",
                                        json_attributes_topic=f"{base}/internet/attributes"))
            self.switches.add(mac)
        elif mac in self.switches:
            self._pub(topic, "")
            self.switches.discard(mac)
        for mid, platform, name, enabled, extra in METRICS:
            cfg = self._base(f"{n}_{i}_{mid}", name, dev, state_topic=f"{base}/m/{mid}", **extra)
            if not enabled:
                cfg["enabled_by_default"] = False
            if mid in ("open_ports", "data_today", "response_time", "packet_loss"):
                cfg["json_attributes_topic"] = f"{base}/m/{mid}/attributes"
            self._pub(f"{self.disc}/{platform}/{n}/{i}_{mid}/config", cfg)

    def _remove_device(self, mac: str) -> None:
        i, n = self._id(mac), self.node
        for t in [f"device_tracker/{n}/{i}", f"sensor/{n}/{i}_ip", f"switch/{n}/{i}_internet"] + [
                f"{platform}/{n}/{i}_{mid}" for mid, platform, *_ in METRICS]:
            self._pub(f"{self.disc}/{t}/config", "")
        self.shared.discard(mac)
        self.switches.discard(mac)
        self.pings.pop(mac, None)
        self.ports.pop(mac, None)
        self._save_shared()

    def _save_shared(self) -> None:
        (self.ctx.data_dir / "shared.json").write_text(json.dumps(sorted(self.shared)), "utf-8")

    def _load_shared(self) -> set[str]:
        try:
            return set(json.loads((self.ctx.data_dir / "shared.json").read_text("utf-8")))
        except (OSError, ValueError):
            return set()

    # ---------- state ----------
    async def _publish_all(self, force: bool = False) -> None:
        devs = self.ctx.devices()
        now = time.time()
        unknown = [{"name": self._name(m, d), "ip": d.get("ip"), "mac": m, "vendor": d.get("vendor"),
                    "host_name": d.get("hostname"), "online": now - (d.get("last_seen") or 0) < ONLINE_S,
                    "first_seen": _iso(d.get("first_seen"))}
                   for m, d in devs.items() if not d.get("trusted")]
        unknown.sort(key=lambda x: x["first_seen"] or "", reverse=True)
        # No last_seen here: it changes all the time and would resend the list every round.
        # Home Assistant limits attribute size, so the list is capped (the count is not).
        self._pub(f"{self.pre}/unknown_devices", {"count": len(unknown), "devices": unknown[:40]}, force=force)

        want = {m for m, d in devs.items() if d.get("share")}
        if want:
            await self._prepare_round(want)
        for mac in self.shared - want:  # unticked or forgotten
            self._remove_device(mac)
        can_pause = self.ctx.can_pause
        protected = self.ctx.protected() if can_pause else {}
        paused = self.ctx.paused() if can_pause else set()
        changed = False
        for mac in sorted(want):
            d = devs[mac]
            with_switch = can_pause and mac not in protected
            if force or mac not in self.shared or (mac in self.switches) != with_switch \
                    or self.sent.get(f"name:{mac}") != self._name(mac, d):
                self._discover_device(mac, d, with_switch)
                self.sent[f"name:{mac}"] = self._name(mac, d)
                if mac not in self.shared:
                    self.shared.add(mac)
                    changed = True
            await self._publish_device(mac, d, mac in paused, with_switch, force)
        if changed:
            self._save_shared()

    async def _publish_device(self, mac: str, d: dict, paused: bool, with_switch: bool, force: bool) -> None:
        i = self._id(mac)
        base = f"{self.pre}/device/{i}"
        online = time.time() - (d.get("last_seen") or 0) < ONLINE_S
        # Only things that rarely change: speed, signal and last seen have their own sensors.
        attrs = {"ip": d.get("ip"), "mac": mac, "host_name": d.get("hostname"), "vendor": d.get("vendor"),
                 "netmaster_name": d.get("name"), "known": bool(d.get("trusted")),
                 "randomized_mac": bool(d.get("randomized")), "first_seen": _iso(d.get("first_seen")),
                 "internet_paused": paused}
        t = self.ctx.traffic(mac) or {}
        if t:
            attrs |= {"connection": _conn(t.get("conn")), "ssid": t.get("ssid")}
        top = await self._top(mac, d.get("ip"))
        if top is not None:
            attrs["top_domains"] = [x["domain"] for x in top]
            attrs["top_domains_24h"] = [{"domain": x["domain"], "lookups": x["n"], "blocked": x.get("blocked") or 0}
                                        for x in top]
        self._pub(f"{base}/state", "home" if online else "not_home", force=force)
        self._pub(f"{base}/attributes", attrs, force=force)
        self._pub(f"{base}/ip", d.get("ip") or "", force=force)
        if with_switch:
            self._pub(f"{base}/internet", "OFF" if paused else "ON", force=force)
        values, attributes = self._metrics(mac, d, online, t, top)
        for mid, platform, *_ in METRICS:
            self._pub_value(f"{base}/m/{mid}", values.get(mid), platform, mid, force)
        for mid, a in attributes.items():
            self._pub(f"{base}/m/{mid}/attributes", a, force=force)

    def _pub_value(self, topic: str, v, platform: str, mid: str, force: bool) -> None:
        """Sends a measurement only when it changed; numbers only when they moved more than DEADBAND."""
        old = self.values.get(topic, ...)
        if not force and old is not ... and isinstance(v, (int, float)) and isinstance(old, (int, float)) \
                and not isinstance(v, bool) and mid in DEADBAND:
            absolute, relative = DEADBAND[mid]
            diff = abs(v - old)
            if diff < absolute or diff < relative * max(abs(v), abs(old)):
                if not (mid == "data_today" and v < old):  # midnight: the new day starts at 0
                    return
        if platform == "binary_sensor":
            payload = "ON" if v else "OFF"
        else:
            payload = "None" if v is None else str(v)  # "None" = unknown in Home Assistant
        if not force and self.sent.get(topic) == payload:
            return
        self._pub(topic, payload, force=force)
        if self.sent.get(topic) == payload:  # really sent (connected)
            self.values[topic] = v

    async def _prepare_round(self, macs: set[str]) -> None:
        """What every device's measurements need, read once per round."""
        try:
            st = self.ctx.status() or {}
        except Exception as e:
            self.ctx.log.info("Status for Home Assistant failed: %s", e)
            st = {}
        ports = st.get("ports") or {}
        pings = {t.get("host"): t for t in st.get("targets") or [] if t.get("kind") == "device" and t.get("host")}
        self.round = {"open": ports.get("open") or {}, "names": ports.get("names") or {},
                      "risky": set(ports.get("risky") or []), "pings": pings}
        await asyncio.gather(self._ping(macs, pings), self._scan_ports(macs))
        now = time.time()
        lt = time.localtime(now)
        midnight = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
        if now - self.usage[0] >= USAGE_EVERY_S or self.usage[1] != midnight:
            def read():
                marks = ",".join("?" * len(macs))
                rows = self.ctx.db.query(f"SELECT mac, SUM(down) AS d, SUM(up) AS u FROM usage "
                                         f"WHERE ts >= ? AND mac IN ({marks}) GROUP BY mac", (midnight, *sorted(macs)))
                return {r["mac"]: [r["d"] or 0, r["u"] or 0] for r in rows}
            try:
                self.usage = (now, midnight, await self.ctx.to_thread(read))
            except Exception as e:
                self.ctx.log.info("Data used today failed: %s", e)

    def _online_ips(self, macs: set[str]) -> dict[str, str]:
        devs, now = self.ctx.devices(), time.time()
        return {m: devs[m]["ip"] for m in macs if m in devs and devs[m].get("ip")
                and now - (devs[m].get("last_seen") or 0) < ONLINE_S}

    async def _ping(self, macs: set[str], measured: dict) -> None:
        """One ping per device and round, for devices NetMaster does not already ping (routers, access points)."""
        try:
            from netmaster.probes import ping_once
        except ImportError:
            return
        for m in list(self.pings):
            if m not in macs:
                del self.pings[m]
        todo = {m: ip for m, ip in self._online_ips(macs).items() if ip not in measured}
        if not todo:
            return
        results = await asyncio.gather(*(self.ctx.to_thread(ping_once, ip, 1000) for ip in todo.values()),
                                       return_exceptions=True)
        now = time.time()
        for m, ms in zip(todo, results):
            p = self.pings.setdefault(m, [])
            p.append((now, None if isinstance(ms, BaseException) else ms))
            p[:] = [x for x in p if now - x[0] <= PING_WINDOW_S]

    async def _scan_ports(self, macs: set[str]) -> None:
        """The same port check as NetMaster's own, but every few minutes for the devices you share."""
        try:
            from netmaster.insights import PORTS
        except ImportError:
            return
        now = time.time()
        for m in list(self.ports):
            if m not in macs:
                del self.ports[m]
        todo = {m: ip for m, ip in self._online_ips(macs).items()
                if now - self.ports.get(m, (0, "", []))[0] >= PORTS_EVERY_S or self.ports[m][1] != ip}
        if not todo:
            return
        sem = asyncio.Semaphore(40)

        async def probe(ip: str, port: int) -> bool:
            async with sem:
                try:
                    _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), 0.8)
                    w.close()
                    return True
                except Exception:
                    return False
        for m, ip in todo.items():
            found = await asyncio.gather(*(probe(ip, p) for p in PORTS))
            self.ports[m] = (now, ip, sorted(p for p, ok in zip(PORTS, found) if ok))

    def _ping_result(self, mac: str, ip: str | None) -> tuple[float | None, float | None, bool]:
        """(response time ms, packet loss %, measured) from NetMaster's own ping or this module's."""
        t = self.round.get("pings", {}).get(ip)
        if t:
            return (t.get("median_ms") if t.get("state") != "down" else None), t.get("loss_pct"), True
        p = [ms for _, ms in self.pings.get(mac) or []]
        if not p:
            return None, None, False
        ok = sorted(x for x in p if x is not None)
        return (round(ok[len(ok) // 2], 1) if ok else None), round(100 * (len(p) - len(ok)) / len(p)), True

    def _metrics(self, mac: str, d: dict, online: bool, t: dict, top) -> tuple[dict, dict]:
        """(value per measurement, attributes per measurement). None = unknown (shown as unknown, not 0)."""
        r = self.round
        own = self.ports.get(mac)
        found = own[2] if own else r.get("open", {}).get(mac)
        try:
            from netmaster.insights import PORTS, RISKY
        except ImportError:
            PORTS, RISKY = {int(k): v for k, v in r.get("names", {}).items()}, r.get("risky", set())
        ms, loss, pinged = self._ping_result(mac, d.get("ip"))
        seen = d.get("last_seen")
        if seen and online:  # changes all the time while online: to the 10 minutes, so it is sent 6 times an hour
            seen -= seen % 600
        down, up = self.usage[2].get(mac, [0, 0])
        mb = lambda b: round(b / 1e6, 1)
        rate = lambda v: round((v or 0) * 8 / 1e6, 1) if t else None
        ports = [f"{p} ({PORTS.get(p, '?')})" for p in found] if found is not None else None
        values = {
            "download": rate(t.get("down")), "upload": rate(t.get("up")),
            "data_today": mb(down + up) if t or mac in self.usage[2] else None,
            "signal": t.get("signal") if t else None,
            "connection": _conn(t.get("conn")) if t else None,
            "wifi_network": (t.get("ssid") or None) if t else None,
            "open_ports": len(found) if found is not None else None,
            "risky_port": bool(found and any(p in RISKY for p in found)),
            "response_time": ms if online else None, "packet_loss": loss if online else None,
            "online": online,
            "top_site": top[0]["domain"] if top else None,
            "last_seen": re.sub(r"(\d\d)(\d\d)$", r"\1:\2", _iso(seen) or "") or None,  # +01:00
        }
        attributes = {
            "open_ports": {"ports": ports, "risky_ports": [x for p, x in zip(found or [], ports or []) if p in RISKY]},
            "data_today": {"downloaded_mb": mb(down), "uploaded_mb": mb(up)},
            "response_time": {"measured": pinged, "window_minutes": PING_WINDOW_S // 60},
            "packet_loss": {"measured": pinged, "window_minutes": PING_WINDOW_S // 60},
        }
        return values, attributes

    async def _top(self, mac: str, ip: str | None):
        cached = self.top.get(mac)
        if cached and time.time() - cached[0] < TOP_EVERY_S and cached[2] == ip:
            return cached[1]
        try:
            top = await self.ctx.to_thread(self.ctx.top_domains, ip, 24, 3)
        except Exception as e:
            self.ctx.log.info("Top sites for %s failed: %s", mac, e)
            top = cached[1] if cached else None
        self.top[mac] = (time.time(), top, ip)
        return top

    async def _set_internet(self, macid: str, internet: bool) -> None:
        mac = ":".join(macid[i:i + 2] for i in range(0, 12, 2))
        d = self.ctx.devices().get(mac)
        if not d or not d.get("share") or mac not in self.switches:
            return  # only devices that have an Internet switch (never the router or the NetMaster server)
        topic = f"{self.pre}/device/{macid}/internet"
        try:
            paused = await self.ctx.pause(mac, not internet)
            self._pub(f"{topic}/attributes", {"last_error": None}, force=True)
        except Exception as e:
            paused = mac in self.ctx.paused()
            self.ctx.log.warning("Internet switch for %s: %s", mac, e)
            self._pub(f"{topic}/attributes", {"last_error": str(e), "last_error_at": _iso(time.time())}, force=True)
        self._pub(topic, "OFF" if paused else "ON", force=True)

    # ---------- alerts ----------
    def _subject(self, ev: dict) -> tuple[str | None, dict | None, str | None]:
        """(MAC, device, IP) the alert is about, from its source (a MAC or an IP)."""
        src = str(ev.get("source") or "").strip().lower()
        if MAC_RX.match(src):
            d = self.ctx.devices().get(src)
            return src, d, (d or {}).get("ip")
        if IP_RX.match(src):
            m, _ = self.ctx.device_by_ip(src)
            return (m, self.ctx.devices().get(m), src) if MAC_RX.match(m) else (None, None, src)
        return None, None, None

    def _describe(self, ev: dict, kind: str) -> dict:
        """Everything about an alert: what happened, which device, and the parts that differ per type."""
        mac, d, ip = self._subject(ev)
        title, detail = ev.get("title") or "", ev.get("detail") or ""
        name = self._name(mac, d) if d else None
        p = {"event_type": kind, "type_name": KINDS[kind], "severity": ev.get("severity"), "title": title,
             "detail": detail, "message": title, "time": _iso(ev.get("ts")), "source": ev.get("source"),
             "netmaster_event_id": ev.get("id"),
             "device_name": name, "ip": ip, "mac": mac, "vendor": None, "host_name": None, "known_device": None,
             "randomized_mac": None, "online": None, "connection": None, "ssid": None, "signal": None,
             "first_seen": None, "last_seen": None, "in_home_assistant": None}
        if d:
            p |= {"vendor": d.get("vendor"), "host_name": d.get("hostname"), "known_device": bool(d.get("trusted")),
                  "randomized_mac": bool(d.get("randomized")),
                  "online": time.time() - (d.get("last_seen") or 0) < ONLINE_S,
                  "first_seen": _iso(d.get("first_seen")), "last_seen": _iso(d.get("last_seen")),
                  "in_home_assistant": mac in self.shared}
            t = self.ctx.traffic(mac) or {}
            p |= {"connection": t.get("conn"), "ssid": t.get("ssid"), "signal": t.get("signal")}
        # The parts that differ per type, as their own attributes so automations need no parsing.
        if kind == "new_open_port" and (m := re.search(r": (\d+) \((.+)\)$", title)):
            p |= {"port": int(m.group(1)), "service": m.group(2)}
        elif kind == "internet_exposed_port" and (m := re.match(r"([\d.]+): ([\d, ]+)", detail)):
            p |= {"public_ip": m.group(1), "ports": [int(x) for x in m.group(2).split(",") if x.strip()]}
        elif kind == "new_server_program":
            p["program"] = title.rsplit(": ", 1)[-1]
            lines = detail.splitlines()
            p["path"] = lines[0] if lines else None
            if m := re.search(r"Talking to (\S+?)\.?(?:\s|$)", detail):
                p["remote_ip"] = m.group(1)
        elif kind == "mac_flapping" and (m := re.search(r"Latest (\S+) → (\S+?)\.", detail)):
            p |= {"previous_mac": m.group(1), "new_mac": m.group(2)}
        # One readable line for notifications: the title plus the device, unless the title already names it.
        elif kind == "risky_services":
            p["findings"] = [x.strip() for x in detail.splitlines() if x.strip()]
        who = list(dict.fromkeys(x for x in (name, ip, mac) if x and x not in title))
        first = detail.splitlines()[0].strip() if detail else ""
        if who:
            p["message"] = f"{title} ({', '.join(who)})"
            if kind.startswith("router_") and first:  # the device is the router; the log line says what happened
                p["message"] += f" – {first}"
        elif kind == "risky_services" and p["findings"]:
            p["message"] = f"{title}: {', '.join(p['findings'][:6])}{' …' if len(p['findings']) > 6 else ''}"
        elif first and len(first) <= 120 and kind != "other":
            p["message"] = f"{title} – {first}"
        return p

    def _alert(self, ev: dict) -> None:
        kind = ev.get("kind") or "other"
        if kind not in KINDS:
            kind = "other"
        payload = self._describe(ev, kind) | {"test": False}
        self._pub(f"{self.pre}/security/alert", payload, retain=False, force=True)
        self._pub(f"{self.pre}/security/{kind}", payload, retain=False, force=True)
        self._pub(f"{self.pre}/security/last", payload, force=True)  # retained: the sensor keeps it after restarts
        self.alerts += 1

    # ---------- test button ----------
    def action_options(self, action_id: str) -> list[dict] | None:
        if action_id != "test_alert":
            return None
        return [{"value": "test", "label": "Test alert (event type: test)"}] + [
            {"value": k, "label": f"{v} (event type: {k})"} for k, v in KINDS.items() if k != "test"]

    async def action(self, action_id: str, value: str | None = None) -> str:
        if action_id != "test_alert":
            raise ValueError("Unknown action")
        if not self.connected:
            raise RuntimeError(self.last_error or f"Not connected to the broker {self.host}:{self.port}")
        kind = value if value in KINDS else "test"
        self._test_alert(kind)
        return f"Sent a test alert with event type \"{kind}\". Look at Security alert / Last security alert in Home Assistant."

    def _test_alert(self, kind: str) -> None:
        """A made-up alert with realistic content, about the NetMaster computer (or any known device)."""
        devs = self.ctx.devices()
        local = self.ctx.local_ip
        mac = next((m for m, d in devs.items() if local and d.get("ip") == local), None) or next(iter(devs), None)
        d = devs.get(mac) or {}
        name, ip = self._name(mac, d) if mac else "Example device", d.get("ip") or "192.0.2.10"
        samples = {
            "new_open_port": (f"New open port on {name}: 8080 (HTTP-alt)", f"{ip} now accepts connections on port 8080."),
            "new_device": ("New device on the network", f"IP {ip} · MAC {mac or '02:00:00:00:00:01'}"),
            "new_server_program": ("New program on the server is using the internet: example.exe",
                                   "C:\\Example\\example.exe\nTalking to 203.0.113.10. Not validly signed (NotSigned)."),
            "internet_exposed_port": ("New port visible from the internet", "203.0.113.1: 8080"),
            "risky_services": ("Risky services found in the network", f"{name}: 23 (Telnet)\n{name}: 445 (SMB)"),
            "mac_flapping": (f"{ip} keeps changing MAC address",
                             "Latest 02:00:00:00:00:01 → 02:00:00:00:00:02. May be an IP conflict or ARP spoofing."),
            "heavy_upload": (f"Heavy upload from {name}", f"{name} has uploaded over 40 Mbit/s for 30 minutes."),
        }
        title, detail = samples.get(kind, (KINDS[kind], "This is a test alert from NetMaster. Nothing has happened."))
        ev = {"title": title, "detail": detail, "source": mac or "", "severity": "warning", "ts": time.time(), "id": None}
        p = self._describe(ev, kind)
        p |= {"test": True, "title": "TEST: " + p["title"], "message": "TEST: " + p["message"]}
        self._pub(f"{self.pre}/security/alert", p, retain=False, force=True)
        self._pub(f"{self.pre}/security/{kind}", p, retain=False, force=True)
        self._pub(f"{self.pre}/security/last", p, force=True)

    # ---------- main loop ----------
    async def run(self) -> None:
        if not self.host:
            self.last_error = "Set the MQTT broker address in the module settings"
            return
        if not hasattr(self.ctx, "subscribe_events"):
            self.last_error = "This module needs NetMaster 0.2.0 or later. Update NetMaster first."
            return
        self.loop = asyncio.get_running_loop()
        self.shared = self._load_shared()
        self.switches = set(self.shared)  # so stale switches are removed when they no longer apply
        events = self.ctx.subscribe_events()
        await self.ctx.to_thread(self._connect)
        next_round = 0.0
        while True:
            try:
                if self.resend.is_set() and self.connected:
                    self.resend.clear()
                    self.sent.clear()
                    self._discover_hub()
                    await self._publish_all(force=True)
                    next_round = time.time() + self.interval
                elif self.connected and time.time() >= next_round:
                    await self._publish_all()
                    next_round = time.time() + self.interval
                if self.connected:
                    self.ok()
                elif not self.last_error:
                    self.last_error = f"Connecting to {self.host}:{self.port}…"
                try:
                    ev = await asyncio.wait_for(events.get(), timeout=2)
                except asyncio.TimeoutError:
                    continue
                if ev.get("category") == "security" and self.connected:
                    self._alert(ev)
                elif ev.get("category") == "system" and ev.get("title", "").startswith("Internet "):
                    next_round = 0  # paused/resumed somewhere: update the switch now
            except asyncio.CancelledError:
                raise
            except Exception as e:
                self.error(e)
                await asyncio.sleep(5)

    def stop(self) -> None:
        if self.client:
            try:
                self.client.publish(f"{self.pre}/status", "offline", qos=1, retain=True)
                self.client.disconnect()
                self.client.loop_stop()
            except Exception:
                pass

    def status(self) -> dict:
        return {"host": self.host, "name": "Home Assistant", "connected": self.connected,
                "devices": len(self.shared), "alerts_sent": self.alerts}
