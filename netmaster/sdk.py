"""Module SDK: everything a NetMaster module needs.

NetMaster itself is the frame: it stores, shows, notifies and gives modules places to draw in and ways to work
together. What the app can do comes from modules, each with its own methods, settings, views and translations.
The core knows no module by name, so anything below is as open to your module as to the ones that come with NetMaster.

Where a module can draw and join in (NetMaster 0.3.0+), all optional:

    panel()            boxes on any page. "place" says where: "overview", "devices", "network", "security",
                       "watch" or "settings" (the module's own page), with "/part" for a part of that page:
                       "network/wifi", "network/internet", "watch/events". A part that does not exist is made, with the
                       name in "place_label": {"place": "network/zigbee", "place_label": "Zigbee"}. A page that does not
                       exist is made too: {"place": "cameras", "place_label": "Cameras"}, or "cameras/garden".
    web.js             the module's own views, lists and details sheets inside its boxes (see below)
    device_columns()   columns in the device list, with device_cells() for their values
    device_info()      lines in a device's details
    device_actions()   what the module can do with a device: in the device's own menu in the list, and in its details
    attention()        things for the user to deal with, on top of the Overview
    status()           services and rows, device_info(), protect() and the rest described below
    emit(), record()   events (with their own choices under Notifications) and graphs

Lists. Most things are lists that any module can add to, so two modules that deal with the same thing end up together:

    a shared box       panels with the same "list" in the same place become one box, each module with its rows and buttons:
                       {"place": "network/wifi", "list": "wifi-control", "title": "Wi-Fi on and off", "rows": [...]}.
                       NetMaster's own are "routers" (network/wifi) and "tools" (network/internet,
                       the part called Troubleshoot)
    a router's row     "router": "192.168.0.1" puts a panel behind Manage on that router's row in the list of routers.
                       "bands": {"2.4 GHz": {"on": true, "channel": 6}} and "badges": [{"text", "state"}] are shown on
                       the row itself, and a row's "short" is its name there (NetMaster 0.4.6+)
    graphs             "charts": true (or "folded") draws what record() has saved in that panel (NetMaster 0.4.6+)
    width              boxes stand side by side when there is room. "wide": true gives a box the whole width (a chart)
    contribute()       anything for other modules' lists: {"name of the list": [items]}. A module reads its list with
                       ctx.collect("name of the list"), and says in its own text what an item looks like. Example:
                       Network health collects "wifi_advice"

How modules use each other: put a word of your choice in "provides" in module.json and describe the methods that come
with it. Any module finds it with ctx.provider("word") (the first one running, or None) or ctx.providers("word"), and
calls its methods directly. Words in use, so that modules from different authors fit together:

    "router", "dns", "smart_home", "logs"   see below
    "wifi"     can read and change a router's Wi-Fi. wifi_control(), router_load(), wifi_settings(), tune(where, band, **change),
               restore(where, band), hold_off(where, band, seconds), turn_on(where, band), restart(where), reach()
               (described in modules/tplink_router/module.py)
    "wifi_scan" scan_wifi() -> networks heard by this computer's Wi-Fi card
               [{"bssid", "ssid", "freq", "center", "width", "signal", "busy" (% of the time the channel is in use)}]
    "zigbee"   zigbee_channel() -> int | None
    "network_check" the user checks the whole network there (Network → Troubleshoot). Leave advice about channels and
               router settings to it, with contribute(): {"wifi_advice": [...]} (described in modules/wifi_health/module.py)

"recognizes" in module.json is a regular expression for the makes and names of devices the module can talk to, for
example "tp-?link|archer|deco". NetMaster then leads the user from such a router straight to the module.

A module is a folder with two files:

    my_module/
        module.json   # name, version, settings the user fills in, what it provides
        module.py     # a class called Module

module.py:

    from netmaster.sdk import ModuleBase

    class Module(ModuleBase):
        async def run(self):            # runs in the background while the module is enabled
            while True:
                text = await self.ctx.to_thread(fetch_log, self.settings["host"])
                for line in text.splitlines():
                    self.ctx.add_log(line, self.settings["host"])
                self.ok()                # shows "working" in the Modules list
                await self.ctx.sleep(300)

        def status(self) -> dict:        # optional extra info shown in the UI
            return {}

What a module can provide (module.json "provides"), and the methods/attributes that come with it:

    "logs"    - nothing extra, just call ctx.add_log(...) for each log line.
    "router"  - call ctx.report_clients([...]) with connected clients and their traffic.
                Optional: self.blocked (list of MACs), self.audit (list of checks), self.public_ip,
                block(mac, on, name) -> list of blocked MACs.
    "dns"     - a DNS filter (e.g. AdGuard Home, Pi-hole).
                top(hours) -> {ip: {"top": [...], "blocked": n, "total": n, "sites": n}}
                device(ip, hours) -> {"domains": [...], "total": n, "blocked": n, "distinct": n}
                Optional: rules(), add_rule(domain, action, client_ip), remove_rule(rule), protect() -> {ip: reason}

    "smart_home" - shares devices the user picked ("Show in ...", devices()[mac]["share"]) with a smart-home
                system. Use subscribe_events(), traffic(), top_domains(), paused() and pause(mac, on).

Several router modules may run at once (a firewall and a Wi-Fi controller): their clients are merged and
the one with block() is used for pausing.

Helpers: HttpSession / http_request (JSON, forms, Basic auth, cookies, self-signed certificates),
http_get, ServiceWatch. ctx.record(key, value, label, unit) keeps history for a graph ("charts" in a panel).
device_info(mac, ip) adds lines to a device's details in the device list. ctx.status() returns what
GET /api/status does. A setting of type "select" with "options" shows a drop-down list.

module.json may also declare
    "notifications": [{"id": "on_battery", "group": "Power", "label": "UPS on battery",
                       "desc": "...", "match": "regex for the event titles", "default": true}]
so the user can turn the module's alerts on and off, and the module folder may hold a strings.tsv
(first row: en<TAB>sv<TAB>... , then one row per English text) with its translations.

Any module may also return {"service": ServiceWatch(...).status()} from status() to show up in the
Services panel ({"services": [...]} for several, each optionally with "value" and "detail" text),
{"rows": [{"label", "value", "state": "up"|"degraded"|"down"}]} to list what it watches: shown under
Monitoring when the module has no panel. Settings only hold choices, so there only rows with "setup": True show,
and protect() -> {ip: reason} for devices that must never be paused.

A module may also show its own panel on the Overview (the user can hide or move it like the others):
implement panel() -> {"title", "subtitle", "svg", "rows", "note"} and raise self.panel_rev each time the
content changes; the page then fetches it again. "svg" is shown as an image (no scripts run in it), so use
colours that read on both dark and light backgrounds. "rows" are listed under it like the card's rows.
NetMaster 0.2.17+: a row may add "detail" (raw text behind a click) and "actions" (buttons, see below).
"actions": [{"id", "label", "value", "style": "primary" | "danger", "options": [{"value", "label"}]}] are
buttons; the id must be one of the module's actions in module.json (add "panel_only": true there to keep
it out of the Settings card, and "disrupts": true when it takes a router or Wi-Fi down, see ctx.expect()), and action(id, value) gets the value or the chosen option.
"sections": [{"id", "title", "badge", "open", "note", "actions", "rows", "filter", "countdown"}] are
folds under the picture that stay open or closed while the panel updates; "filter": true adds a search
box and a problems-only choice. "countdown": {"seconds", "label"} ticks down on the page by itself.
NetMaster 0.2.18+: {"panels": [panel, ...]} shows several boxes. Each has an "id" and a "tab": "overview"
(default), "devices" or "tools" (from 0.3.0 use "place" instead, see the top), and may add "filter": true, "link": {"tab", "label", "panel"} and
"progress": {"label", "step", "of", "started", "seconds"} (a progress bar while the module works; seconds 0: no estimate).
NetMaster 0.2.29+: "tab": "settings" puts a panel in the module's own card under Settings → Modules, as a fold
("open": true to start open). Everything that is only a choice belongs there; other panels show what is going on
and may lead there with "link": {"tab": "settings", "label": "Settings", "panel": id}. An older NetMaster shows
such a panel on the Overview. Put "netmaster": "0.2.29" in module.json when a module needs at least that version:
it is then not offered until NetMaster itself is updated (NetMaster 0.2.30+).
NetMaster 0.2.25+: the module's own view. List web.js (and web.css) under "files" and "web" in module.json.
web.js is an ES module: `export default function setup(nm) { return {views: {name: (section) => html}} }`.
A section with "view": name is then drawn by the module itself; without it (an older NetMaster, or a view
that fails) NetMaster shows the section's rows as a plain list, so keep "value" on every row. The helpers:
  nm.esc(text), nm.parts(text)       escape; split "a · b" into parts translated one by one
  nm.acts(actions, {compact, icons}) the row's buttons, wired by NetMaster; compact: only the icon (svg by name)
  nm.isOpen(k), nm.setOpen(k, v), nm.openAttr(k)   what stays open across redraws (<details ${nm.openAttr(k)}>)
  nm.load(k, default), nm.save(k, v) kept in this browser, per module
  nm.on(type, selector, fn)          an event inside the module's panels or its details sheet: fn(event, element)
  nm.table({id, columns, rows, label, cell, acts})  a list like NetMaster's own: sort by clicking a heading, choose
                                     columns, scroll sideways (NetMaster 0.3.0+; the options are described in web/app.js)
  nm.sheet(() => ({title, state, html}))   the details sheet at the side, drawn again when the data changes
  nm.redraw()                        draw the module's panels again
Rows marked data-q="lowercase text" follow the section's filter. Text is written in English and translated
with the module's strings.tsv. Colours: NetMaster's theme (var(--ok), --warn, --bad, --muted, --border, …).

Raise Busy when the device refuses because someone else is logged in. NetMaster then waits and
never forces its way in (it must never log the user out of their router's web page).
"""
from __future__ import annotations

import asyncio
import logging
import time
from pathlib import Path


class Busy(Exception):
    """The device is busy (for example: someone else is logged in to its web page). Try again later."""


class Context:
    """What NetMaster gives a module. Use these instead of reaching into NetMaster's internals."""

    def __init__(self, manager, module_id: str, data_dir: Path, device: str = "1", place: str | None = None):
        self._m = manager
        self.id = module_id
        # A module with "devices" in its module.json runs once per router, server ... the user has added.
        self.device = device              # which one this is: "1" for the first, and never used again for another
        self.many = place is not None     # does the user have more than one
        self._place = place
        self.key = module_id if device == "1" else f"{module_id}@{device}"
        self.data_dir = data_dir          # a private folder the module may write to
        self.module_dir = data_dir.parent / module_id   # the folder all devices of the module share
        self.log = logging.getLogger(f"netmaster.module.{self.key}")
        self.db = manager.db              # Database: query(sql, args), execute(sql, rows), get_meta/set_meta
        self.cfg = manager.cfg            # NetMaster's settings (read only)
        self._listeners: list = []

    # --- one of several devices ---
    def meta_key(self, name: str) -> str:
        """The key to use with db.get_meta/set_meta for something that is kept per device. NetMaster 0.4.0+."""
        return name if self.device == "1" else f"{name}@{self.device}"

    def siblings(self) -> list:
        """The module's other running devices. NetMaster 0.4.0+."""
        return [m for m in self._m.of(self.id) if m.ctx is not self]

    @property
    def device_name(self) -> str:
        """What this device is called: the user's name for it, what it says it is ("name" in status()), or its
        address. Two devices never have the same name. NetMaster 0.4.0+."""
        return self._m.device_names(self.id).get(self.device, self.id)

    def named(self, name: str) -> str:
        """The name, with the device's own name after it when the user has several: "Jellyfin (Attic)". NetMaster 0.4.0+."""
        return f"{name} ({self._m._own_name(self._place) or self._place})" if self._place else name

    # --- the network ---
    @property
    def gateway(self) -> str | None:
        """IP address of the main router."""
        net = self._m.net
        return net.gateway.host if net and net.gateway else None

    @property
    def local_ip(self) -> str | None:
        """IP address of the computer NetMaster runs on."""
        return self._m.local_ip()

    def router_name(self, ip: str) -> str:
        """The name the user gave a router or access point, or the IP."""
        return self.cfg.routers.get(ip, ip)

    def devices(self) -> dict[str, dict]:
        """Known devices by MAC address: {"ip", "name", "hostname", "vendor", ...}."""
        return self._m.inventory.devices

    def status(self) -> dict:
        """Everything the overview shows, as GET /api/status returns it: "targets" (internet, router ...
        with state, median_ms, loss_pct), "uplink", "services", "checks", "speedtest", "router" and more."""
        return self._m.status_fn()

    # --- other modules ---
    def providers(self, what: str) -> list:
        """The running modules with this word under "provides" in their module.json. Call their methods directly.
        NetMaster 0.3.0+."""
        return [m for m in self._m.providers(what) if m.ctx is not self]

    def provider(self, what: str):
        """The first running module that provides this, or None."""
        return next(iter(self.providers(what)), None)

    def collect(self, name: str) -> list[dict]:
        """Everything the running modules add to this list with contribute(), each item with "module" added."""
        return self._m.collect(name)

    # --- measuring ---
    @staticmethod
    def ping(ip: str, timeout_ms: int = 1000) -> float | None:
        """Response time in ms, or None without an answer. Blocking: call it with to_thread. NetMaster 0.3.0+."""
        from .probes import ping_once
        return ping_once(ip, timeout_ms)

    @staticmethod
    def dns_query(server: str, name: str, timeout_s: float = 3.0) -> float | None:
        """Asks one DNS server for a name: the response time in ms, or None. Blocking. NetMaster 0.3.0+."""
        from .probes import dns_query
        return dns_query(server, name, timeout_s)

    async def trace(self, ip: str, most: int = 20) -> list[dict] | None:
        """The way to an address: [{"n", "ip", "ms"}], without the steps that do not answer. None when it cannot be
        measured. Takes up to a second per step. NetMaster 0.4.2+."""
        try:
            return await self._m.geo.hops(ip, most) if self._m.geo else None
        except Exception as e:
            self.log.info("trace: %s", e)
            return None

    async def arp_scan(self, ip: str | None = None) -> list[tuple[str, str]] | None:
        """Asks one address, or all in the home network, who has it: [(ip, mac)]. An address that is there twice has two
        devices. None when this computer may not (see "l2" in status()). About 4 seconds. NetMaster 0.4.2+."""
        return await self._l2("arping", ip or f"{self.local_ip}/24") if self.local_ip else None

    async def dhcp_offers(self) -> list[dict] | None:
        """Everyone that hands out addresses: [{"server_id", "router", "dns", "src_mac"}]. Leases nothing. None when this
        computer may not. About 6 seconds, since a router can take long to answer. NetMaster 0.4.2+."""
        return await self._l2("dhcp_probe", timeout=6.0)

    async def _l2(self, what: str, *args, timeout: float = 3.0):
        l2 = self._m.l2
        if not l2 or not l2.available:
            return None
        try:
            return await asyncio.to_thread(getattr(l2, what), *args, timeout)
        except Exception as e:
            self.log.info("%s: %s", what, e)
            return None

    def device_by_ip(self, ip: str) -> tuple[str, str]:
        """(MAC, display name) for an IP address, or (ip, ip) when unknown."""
        for mac, d in self._m.inventory.devices.items():
            if d.get("ip") == ip:
                return mac, d.get("name") or d.get("hostname") or d.get("vendor") or ip
        return ip, ip

    def traffic(self, mac: str) -> dict | None:
        """Live traffic for a device from the router module: {"down", "up" (bytes/s), "usage", "signal", "ssid", "conn"}."""
        return self._m.traffic.get(mac)

    def top_domains(self, ip: str, hours: float = 24, n: int = 3) -> list[dict] | None:
        """The sites a device looked up most, from the DNS filter module: [{"domain", "n", "blocked"}].
        None when no DNS filter module runs. Blocking: call it with to_thread."""
        d = self._m.provider("dns")
        if not d or not ip:
            return None
        return (d.device(ip, hours).get("domains") or [])[:n]

    # --- pausing internet for a device ---
    @property
    def can_pause(self) -> bool:
        """True when a router module that can pause devices is running."""
        return bool(self._m.pause_fn and any(hasattr(r, "block") for r in self._m.providers("router")))

    def paused(self) -> set[str]:
        """MAC addresses whose internet is paused right now (by any router module)."""
        return self._m.blocked()

    def protected(self) -> dict[str, str]:
        """{mac: reason} for devices that can never be paused (the router, the NetMaster server ...)."""
        return self._m.protected_fn()

    async def pause(self, mac: str, paused: bool) -> bool:
        """Pause or resume internet for a device. Returns whether it is paused now.
        Raises an exception with a readable message when it is not allowed or the router refuses."""
        if not self._m.pause_fn:
            raise RuntimeError("Pausing is not available")
        return await self._m.pause_fn(mac.lower(), paused, self._m.installed().get(self.id, {}).get("name", self.id))

    # --- events ---
    def subscribe_events(self, maxsize: int = 500) -> asyncio.Queue:
        """A queue that gets every new event as a dict: {"id", "ts", "category", "severity", "title", "detail",
        "source", "kind"}. Call it from run(). It stops when the module stops."""
        loop = asyncio.get_running_loop()
        q: asyncio.Queue = asyncio.Queue(maxsize=maxsize)

        def put(ev):
            try:
                q.put_nowait(ev)
            except asyncio.QueueFull:
                pass

        def listener(ev):
            loop.call_soon_threadsafe(put, dict(ev))

        self._m.events.listeners.append(listener)
        self._listeners.append(listener)
        return q

    def _close(self) -> None:
        for fn in self._listeners:
            try:
                self._m.events.listeners.remove(fn)
            except ValueError:
                pass
        self._listeners.clear()

    # --- reporting ---
    def emit(self, category: str, severity: str, title: str, detail: str = "", key: str = "", kind: str = "") -> None:
        """An event. category: security|disruption|presence|system. severity: info|notice|warning|critical.
        kind: a fixed id for the type of alert (lowercase, _), used by automations such as Home Assistant."""
        self._m.events.emit(category, severity, title, detail, key or self.id, kind=kind)

    # --- restarts and changes NetMaster makes itself ---
    def expect(self, host: str, what: str = "restart", bands: tuple = (), seconds: float | None = None, wide: bool = False):
        """with ctx.expect(ip): send the restart. NetMaster then holds back the alerts it causes until the router is
        back, and alerts if it does not come back. what="wifi": only its Wi-Fi, or these bands ("2g", "5g", "6g"), for
        that many seconds (math.inf: until it is turned on), or else just while the block runs. wide: everything behind it loses contact too (known by
        itself for the main router). If the block raises, nothing is expected. Mark the button in module.json with
        "disrupts": true, so it cannot be pressed in the middle of something. NetMaster 0.4.3+."""
        return self._m.events.planned.expect(host, self.router_name(host), what, tuple(bands), seconds, wide)

    def expected(self, host: str, band: str | None = None) -> bool:
        """Is this router, or this band of it, away because of something planned, or only just back? NetMaster 0.4.3+."""
        return self._m.events.planned.affects(host, band)

    def was_restarted(self, host: str, ts: float) -> bool:
        """Did NetMaster itself restart this router around that time? NetMaster 0.4.3+."""
        return self._m.events.planned.was_restarted(host, ts)

    def restarting(self) -> dict | None:
        """A router that is restarting now, {"name", "host", "until"}: wait before measuring. NetMaster 0.4.3+."""
        return self._m.events.planned.restarting()

    def network_work(self):
        """with ctx.network_work(): around a job that measures or changes the network as a whole. Meanwhile no button
        restarts a router, no module is updated and no speed test runs. NetMaster 0.4.3+."""
        return self._m.events.planned.work(self.key)

    def record(self, key: str, value: float, label: str = "", unit: str = "") -> None:
        """A measurement to keep history for (at most one per minute is stored, kept 30 days). Every key gets
        a small graph in the module's card. key: a fixed id such as "battery"; label: what the user sees."""
        self._m.record(self.id, self.meta_key(key), value, label, unit)

    def add_log(self, line: str, host: str, alarm: bool = True, ts: float | None = None) -> None:
        """One log line from a device. alarm=False stores it without raising alerts (use for old history)."""
        self._m.syslog._line(line, host, alarm=alarm, ts=ts)

    def report_clients(self, clients: list[dict]) -> None:
        """Clients connected to the router. Each: {"ip", "mac", "hostname", "down", "up" (bytes/s),
        "usage" (bytes), "signal", "online_s", "ssid", "conn"}. Only ip and mac are required.
        For a device on this router's or access point's own Wi-Fi, also "ap_ip" (the access point's IP address, or
        "ap": its name when it has none) and "ap_conn" ("host_2g", "host_5g" ...): the device list then shows
        which access point each device uses. Call access_point_read(ip) too."""
        self._m.report_clients(self.key, clients)

    def access_point_read(self, ip: str) -> None:
        """Call when the router or access point with this IP address has told which devices use its Wi-Fi, so that
        NetMaster knows that the devices it did not mention are somewhere else."""
        self._m.report_access_point(ip)

    # --- helpers ---
    @staticmethod
    async def to_thread(fn, *args, **kwargs):
        """Run blocking code (HTTP calls, libraries without async) without freezing NetMaster."""
        return await asyncio.to_thread(fn, *args, **kwargs)

    @staticmethod
    async def sleep(seconds: float) -> None:
        await asyncio.sleep(seconds)


class HttpResponse:
    """What http_request returns. HTTP errors are not raised: check .status (or call .check())."""

    def __init__(self, status: int, headers: dict, body: bytes, url: str):
        self.status, self.headers, self.body, self.url = status, headers, body, url

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def json(self):
        import json
        return json.loads(self.body) if self.body.strip() else None

    def check(self) -> "HttpResponse":
        """Raises a readable error for 4xx/5xx, e.g. "Login refused (HTTP 401)"."""
        if not self.ok:
            what = {401: "Login refused", 403: "Access denied", 404: "Not found"}.get(self.status, "The device answered")
            raise RuntimeError(f"{what} (HTTP {self.status})")
        return self


class HttpSession:
    """Blocking HTTP client for a device's API (run it with ctx.to_thread). Keeps cookies between calls,
    so it works for web logins (UniFi, pfSense), and can use HTTP Basic auth (OPNsense, routers).

        api = HttpSession("https://192.168.1.1", verify_tls=False, auth=(key, secret))
        r = api.get("/api/core/firmware/status").check().json()
        api.post("/api/login", json={"username": u, "password": p})
    """

    def __init__(self, base_url: str = "", verify_tls: bool = True, auth: tuple[str, str] | None = None,
                 headers: dict | None = None, timeout: float = 15):
        import http.cookiejar
        import ssl
        import urllib.request
        self.base = base_url.rstrip("/")
        self.timeout, self.headers = timeout, {"User-Agent": "NetMaster", **(headers or {})}
        ctx = ssl.create_default_context()
        if not verify_tls:   # devices in the home network often have self-signed certificates
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        self.cookies = http.cookiejar.CookieJar()
        self._open = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
                                                 urllib.request.HTTPCookieProcessor(self.cookies)).open
        if auth:
            import base64
            self.headers["Authorization"] = "Basic " + base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()

    def request(self, method: str, path: str, json=None, data: bytes | dict | None = None,
                headers: dict | None = None, timeout: float | None = None, limit: int = 20_000_000) -> HttpResponse:
        import json as _json
        import urllib.error
        import urllib.parse
        import urllib.request
        url = path if "://" in path else self.base + "/" + path.lstrip("/")
        h = {**self.headers, **(headers or {})}
        if json is not None:
            data, h["Content-Type"] = _json.dumps(json).encode(), "application/json"
        elif isinstance(data, dict):
            data, h["Content-Type"] = urllib.parse.urlencode(data).encode(), "application/x-www-form-urlencoded"
        req = urllib.request.Request(url, data=data, headers=h, method=method.upper())
        try:
            with self._open(req, timeout=timeout or self.timeout) as r:
                return HttpResponse(r.status, dict(r.headers), r.read(limit), r.url)
        except urllib.error.HTTPError as e:
            return HttpResponse(e.code, dict(e.headers or {}), e.read(limit) if e.fp else b"", url)

    def get(self, path: str, **kw) -> HttpResponse:
        return self.request("GET", path, **kw)

    def post(self, path: str, **kw) -> HttpResponse:
        return self.request("POST", path, **kw)

    def put(self, path: str, **kw) -> HttpResponse:
        return self.request("PUT", path, **kw)

    def delete(self, path: str, **kw) -> HttpResponse:
        return self.request("DELETE", path, **kw)


def http_request(method: str, url: str, json=None, data=None, headers: dict | None = None,
                 auth: tuple[str, str] | None = None, timeout: float = 15, verify_tls: bool = True) -> HttpResponse:
    """One blocking request (run it with ctx.to_thread). For several calls with a login, use HttpSession."""
    return HttpSession("", verify_tls, auth, timeout=timeout).request(method, url, json=json, data=data, headers=headers)


def http_get(url: str, headers: dict | None = None, timeout: float = 8, verify_tls: bool = True) -> tuple[int, bytes]:
    """A simple blocking GET (run it with ctx.to_thread). Returns (status, body); HTTP errors are not raised."""
    import ssl
    import urllib.error
    import urllib.request
    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": "NetMaster", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, r.read(5_000_000)
    except urllib.error.HTTPError as e:
        return e.code, b""


class ServiceWatch:
    """Up/down tracking for a service, with the same alerts as NetMaster's own service checks.

        watch = ServiceWatch(ctx, "Jellyfin", url)
        await watch.check(lambda: http_get(url + "/health"))   # in your run() loop
    """
    FAILS_BEFORE_ALERT = 2  # a single miss is not an alert

    def __init__(self, ctx: "Context", name: str, url: str):
        self.ctx, self.name, self.url = ctx, ctx.named(name), url
        self.state, self.ms, self.since, self.error, self.fails = "unknown", None, None, None, 0

    async def check(self, probe) -> bool:
        """probe: a blocking function that raises (or returns an HTTP status >= 500) when the service is down."""
        t = time.perf_counter()
        try:
            r = await asyncio.to_thread(probe)
            if isinstance(r, tuple) and isinstance(r[0], int) and r[0] >= 500:
                raise RuntimeError(f"HTTP {r[0]}")
            self.ms, self.error, self.fails = round((time.perf_counter() - t) * 1000, 1), None, 0
            if self.state != "up":
                if self.state == "down":
                    self.ctx.emit("disruption", "info", f"{self.name} is back up",
                                  f"Down for {(time.time() - self.since) / 60:.0f} min.", self.url)
                self.state, self.since = "up", time.time()
            return True
        except Exception as e:
            self.fails += 1
            self.error = f"{type(e).__name__}: {e}"[:160]
            if self.fails >= self.FAILS_BEFORE_ALERT and self.state != "down":
                self.state, self.since = "down", time.time()
                self.ctx.emit("disruption", "critical", f"{self.name} is down", self.error, self.url)
            return False

    def status(self) -> dict:
        """Put this under "service" in your module's status() to show it with the other services."""
        return {"name": self.name, "url": self.url, "state": self.state, "ms": self.ms, "since": self.since,
                "error": self.error}


class ModuleBase:
    """Base class for modules. Override run() and optionally status()."""

    def __init__(self, ctx: Context, settings: dict, meta: dict):
        self.ctx, self.settings, self.meta = ctx, settings, meta
        self.last_ok: float | None = None
        self.last_error: str | None = None
        self.panel_rev = 0  # raise when panel() changes

    async def run(self) -> None:
        """Runs in the background. Usually a loop: fetch, report, self.ok(), sleep."""

    def status(self) -> dict:
        """Extra info for the UI."""
        return {}

    def panel(self) -> dict | None:
        """Optional: a panel on the Overview, {"title", "subtitle", "svg", "rows", "note", "actions", "sections",
        "countdown"} (see the top of this file). Called when the page sees a new panel_rev, so it may do some
        work, but never ask a device here."""
        return None

    def ok(self) -> None:
        """Call after each successful round."""
        self.last_ok, self.last_error = time.time(), None

    def error(self, e: Exception | str) -> None:
        """Call when a round failed. Shown in the Modules list."""
        self.last_error = (f"{type(e).__name__}: {e}" if isinstance(e, Exception) else str(e))[:300]
        self.ctx.log.warning("%s", self.last_error)

    def stop(self) -> None:
        """Called when the module is disabled or NetMaster stops. Close connections here if needed."""

    def device_info(self, mac: str, ip: str | None) -> list[dict] | None:
        """Optional: what this module knows about one device, shown when the user opens it in the device
        list: [{"label": "Switch port", "value": "Core switch, port 5"}]. Called often: use data you
        already have from run(), never ask the device here."""
        return None

    def device_actions(self, mac: str, ip: str | None) -> list[dict] | None:
        """Optional: what the module can do with this device. Shown in its menu in the device list and in its details,
        in the same form as a panel's "actions": [{"id", "label", "value", "style", "options"}]. The id is one of the module's actions in module.json. NetMaster 0.3.0+."""
        return None

    def contribute(self) -> dict[str, list[dict]] | None:
        """Optional: items for lists that other modules read: {"name of the list": [items]}. NetMaster 0.3.0+."""
        return None

    def device_columns(self) -> list[dict] | None:
        """Optional: columns the module adds to the device list: [{"id", "label", "tip", "default": True to show it
        from the start, "first": -1 when the highest value comes first}]. The user picks and sorts. NetMaster 0.3.0+."""
        return None

    def device_cells(self) -> dict[str, dict] | None:
        """The values for device_columns(): {mac: {column id: "text" or {"text", "sort" (number), "state"}}}. Called every
        half minute while the list is shown: use data you already have."""
        return None

    def attention(self) -> list[dict] | None:
        """Optional: what the user should look at now, shown on top of the Overview: [{"label", "value", "state":
        "degraded" | "down", "panel": id of the panel it leads to}]. Called with every status. NetMaster 0.3.0+."""
        return None

    # Buttons in the module's card. Declare them in module.json:
    #   "actions": [{"id": "test", "label": "Send a test", "help": "optional"}]
    def action_options(self, action_id: str) -> list[dict] | None:
        """Optional choices shown as a list next to the button: [{"value": ..., "label": ...}]."""
        return None

    async def action(self, action_id: str, value: str | None = None) -> str:
        """Runs when the button is pressed (value = the chosen option). Return a short message for the user;
        raise an exception to show an error."""
        raise ValueError("This module has no such action")
