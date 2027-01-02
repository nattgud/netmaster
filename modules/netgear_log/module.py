"""NETGEAR router: its log, the devices on its Wi-Fi and its Wi-Fi settings, all from its own web pages."""
from __future__ import annotations

import asyncio
import html
import http.client
import importlib.util
import json
import math
import re
import ssl
import sys
import threading
import time
import urllib.request
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from netmaster.sdk import Busy, ModuleBase


def _sibling(name: str):
    """A file beside this one, loaded fresh with it (never an older copy after an update)."""
    spec = importlib.util.spec_from_file_location(f"netmaster_module_netgear_log_{name}", Path(__file__).with_name(f"{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


wp = _sibling("wifipages")

LINE = re.compile(r"^\[(?P<msg>.+?)\](?P<rest>.*?)\s+\w+day, (?P<date>\w+ \d+,\d{4} \d\d:\d\d:\d\d)\s*$")

MAC = re.compile(r"\b(?:[0-9A-F]{2}[:-]){5}[0-9A-F]{2}\b", re.I)
IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
DEVICE_PAGES = ("DEV_devices.htm", "DEV_device.htm", "DEV_device_info.htm", "DEV_device_dual_band.htm", "DEV_show_device.htm")
BANDS = {"2g": "2.4 GHz", "5g": "5 GHz"}
PERIODS = (("120", "for 2 minutes"), ("900", "for 15 minutes"), ("3600", "for 1 hour"), ("0", "until turned on"))
CONFIRM_S = 20
WIFI_EVERY_S = 1800     # how often the Wi-Fi settings are read: the router is slow, and they seldom change
TUNE_WAIT_S = 90        # the router restarts its Wi-Fi after a change, and its web page can be away meanwhile
ENVELOPE = """<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<SOAP-ENV:Envelope xmlns:SOAPSDK1="http://www.w3.org/2001/XMLSchema" xmlns:SOAPSDK2="http://www.w3.org/2001/XMLSchema-instance" xmlns:SOAPSDK3="http://schemas.xmlsoap.org/soap/encoding/" xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/">
<SOAP-ENV:Header><SessionID>A7D88AE69687E58D9A00</SessionID></SOAP-ENV:Header>
<SOAP-ENV:Body><M1:{action} xmlns:M1="urn:NETGEAR-ROUTER:service:{service}:1">{args}</M1:{action}></SOAP-ENV:Body></SOAP-ENV:Envelope>"""


def band(text: str) -> str | None:
    """"host_2g", "host_5g" or "wifi" for words such as "2.4GHz", "5G Wireless" and "wireless"; None for a cable."""
    t = text.lower()
    if re.search(r"\bwired\b|ethernet|\blan\b", t) and not re.search(r"wireless|ghz", t):
        return None
    if re.search(r"\b5(?:\.0)?\s*g", t):
        return "host_5g"
    if re.search(r"\b2\.4\s*g?|\b2\s*g", t):
        return "host_2g"
    return "wifi" if re.search(r"wireless|wi-?fi|wlan", t) else None


def page_clients(body: str) -> list[dict] | None:
    """The devices on a page called Attached Devices. None when the page holds no such list."""
    text = html.unescape(re.sub(r"<(?!/?(?:tr|th|td|h\d|b)\b)[^>]*>", " ", body, flags=re.I))
    out, head = {}, ""
    rows = re.split(r"<tr\b[^>]*>", text, flags=re.I)
    if all(len(MAC.findall(r)) < 2 for r in rows) and any(re.search(r"<td\b", r, re.I) and MAC.search(r) for r in rows):
        # one device per table row: how it is connected stands in the last cell that says so (not in its name)
        for row in rows:
            m, ip = MAC.search(row), IP.search(row)
            cells = [re.sub(r"<[^>]+>|\s+", " ", c).strip() for c in re.split(r"<td\b[^>]*>", row, flags=re.I)]
            said = [c for c in cells if re.search(r"wired|wireless|\d(?:\.\d)?\s*ghz", c, re.I)]
            if m and (ip or said):
                out[m[0].lower().replace("-", ":")] = {"ip": ip[0] if ip else None, "conn": band(said[-1]) if said else None, "signal": None, "ssid": None}
        if any(c["conn"] for c in out.values()) or len(out) > 1:
            return [{"mac": k, **v} for k, v in out.items()]
        out = {}
    for row in re.split(r"<tr\b[^>]*>|[\n;]", text, flags=re.I):
        plain = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", row)).strip()
        m = MAC.search(plain)
        if not m:
            if re.search(r"wired|wireless|2\.4\s*g|\b5\s*g", plain, re.I) and len(plain) < 120:
                head = plain            # a heading over the rows that follow
            continue
        said = re.search(r"wired|wireless|\d(?:\.\d)?\s*ghz", plain, re.I)
        ip = IP.search(plain)
        out[m[0].lower().replace("-", ":")] = {"ip": ip[0] if ip else None, "conn": band(plain if said else head), "signal": None, "ssid": None}
    return [{"mac": k, **v} for k, v in out.items()] if out else None


def soap_clients(body: str) -> list[dict] | None:
    """The answer to GetAttachDevice2 (xml) or GetAttachDevice ("3@1;ip;name;mac;wireless;54;80;Allow@2;...")."""
    out = []
    for dev in re.findall(r"<Device>(.*?)</Device>", body, re.S):
        f = {k: html.unescape(v.strip()) for k, v in re.findall(r"<(\w+)>([^<]*)</\1>", dev)}
        if MAC.fullmatch(f.get("MAC", "")):
            out.append({"mac": f["MAC"].lower(), "ip": f.get("IP") or None, "conn": band(f.get("ConnectionType", "")),
                        "signal": None, "ssid": f.get("SSID") or None})
    m = re.search(r"<NewAttachDevice>(.*?)</NewAttachDevice>", body, re.S)
    for dev in (html.unescape(m[1]).split("@")[1:] if m else []):
        f = dev.split(";")
        if len(f) > 4 and MAC.fullmatch(f[3].strip()):
            out.append({"mac": f[3].strip().lower(), "ip": f[1] or None, "conn": band(f[4]), "signal": None, "ssid": None})
    return out or None


class Module(ModuleBase):
    def __init__(self, ctx, settings, meta):
        super().__init__(ctx, settings, meta)
        self.host = (settings.get("host") or "").strip()
        self.clients: list[dict] | None = None  # the devices it says are connected; None: it has not told
        self.clients_ts = 0.0
        self.reported = 0.0
        self.ask_next = 0.0
        self.way = ""       # where the list was found ("soap" or a page), so the other places are not tried every time
        self.base = ""      # the address that answers NETGEAR's phone app
        self.richer: bool | None = None     # whether it also answers the newer question, with band and network name
        self.only_band: tuple[float, str] = (0.0, "wifi")   # when one band is switched off: the other one
        self.resyncs: list[float] = []  # times the router restarted its network (NTP sync)
        self._lock = threading.RLock()  # one login at a time
        self.radio: dict[str, bool] = {}        # "2g" -> is it on. Empty: this model has no Wi-Fi pages NetMaster knows
        self.radio_set: dict[str, dict] = {}    # "2g" -> network name, channel, width and so on; "all" for the whole router
        self.radio_error: dict[str, str] = {}
        self.look_next = 0.0
        self.restarted = 0.0
        self.armed: dict[str, float] = {}       # buttons waiting for a second press
        self.was: dict[str, dict] = self._saved("wifi_before.json", dict)       # "2g" -> what tune() changed, as it was before the first change
        self.off_until: dict[str, float] = self._saved("wifi_off.json", float)  # "2g" -> when to turn it on again

    def _saved(self, name: str, kind) -> dict:
        try:
            return {k: kind(v) for k, v in json.loads((self.ctx.data_dir / name).read_text("utf-8")).items()}
        except (OSError, ValueError, AttributeError, TypeError):
            return {}

    def _save(self, name: str, data: dict) -> None:
        (self.ctx.data_dir / name).write_text(json.dumps(data), "utf-8")
        self.panel_rev += 1

    @property
    def ready(self) -> bool:
        return bool(self.host and self.settings.get("password"))

    def _session(self) -> wp.Session:
        return wp.Session(self.host, self.settings.get("username") or "admin", self.settings.get("password") or "")

    def _fetch(self, pages: tuple[str, ...] = ()) -> str:
        with self._session() as s:
            for page in pages:
                status, body = s.get(page)
                if status == 200 and (found := page_clients(body)):
                    self._found(found, page)
                    break
            if time.time() > self.look_next:
                self._look(s)
            return s.log

    def _found(self, clients: list[dict], way: str) -> None:
        self.clients, self.clients_ts, self.way = clients, time.time(), way

    def _soap(self, base: str, service: str, action: str, args: str = "", cookie: str = "") -> tuple[str, str]:
        req = urllib.request.Request(f"{base}/soap/server_sa/", ENVELOPE.format(service=service, action=action, args=args).encode(), {
            "SOAPAction": f"urn:NETGEAR-ROUTER:service:{service}:1#{action}", "Content-Type": "text/xml;charset=utf-8",
            "User-Agent": "SOAP Toolkit 3.0", "Cache-Control": "no-cache", **({"Cookie": cookie} if cookie else {})})
        loose = ssl.create_default_context()    # its certificate is its own
        loose.check_hostname, loose.verify_mode = False, ssl.CERT_NONE
        with urllib.request.urlopen(req, timeout=15, context=loose if base.startswith("https") else None) as r:
            return r.read().decode("utf-8", "replace"), (r.headers.get("Set-Cookie") or "").split(";")[0]

    def _soap_clients(self) -> list[dict] | None:
        """The list the router gives NETGEAR's own phone app. An access point lists the whole network there,
        and says "wireless" only for the devices on its own Wi-Fi."""
        user, pw = (html.escape(self.settings.get(k) or d) for k, d in (("username", "admin"), ("password", "")))

        def ask(base: str, service: str, action: str, args: str = "", cookie: str = "") -> tuple[str, str]:
            try:        # some models hang up on a question they do not know: that must not stop the next one
                return self._soap(base, service, action, args, cookie)
            except (OSError, http.client.HTTPException):
                return "", ""
        for base in [self.base] if self.base else [f"http://{self.host}", f"https://{self.host}", f"http://{self.host}:5000"]:
            body, cookie = ask(base, "DeviceConfig", "SOAPLogin", f"<Username>{user}</Username><Password>{pw}</Password>")
            if not re.search(r"<ResponseCode>0+</ResponseCode>", body):
                continue
            try:
                found = self._ask_clients(lambda s, a: ask(base, s, a, cookie=cookie)[0])
            finally:
                ask(base, "DeviceConfig", "SOAPLogout", cookie=cookie)     # leave no login behind
            if found:
                self.base = base
                return found
        return None

    def _ask_clients(self, ask) -> list[dict] | None:
        found = None if self.richer else soap_clients(ask("DeviceInfo", "GetAttachDevice"))
        if self.richer is not False:
            more = soap_clients(ask("DeviceInfo", "GetAttachDevice2"))
            if more or found:
                self.richer = bool(more)
            found = more or found
        if not found:
            return None
        if any(c["conn"] == "wifi" for c in found):     # it does not say which band: clear when only one is on
            if time.time() - self.only_band[0] > 1800:
                on = [b for b, a in (("host_2g", "GetInfo"), ("host_5g", "Get5GInfo")) if "<NewEnable>0<" not in ask("WLANConfiguration", a)]
                self.only_band = (time.time(), on[0] if len(on) == 1 else "wifi")
            for c in found:
                if c["conn"] == "wifi":
                    c["conn"] = self.only_band[1]
        return found

    def _read(self) -> str:
        with self._lock:
            return self._read_all()

    def _read_all(self) -> str:
        # The log is always first: it raises Busy when someone is logged in, and then nothing more is asked.
        if self.way and self.way != "soap":
            return self._fetch((self.way,))
        text = self._fetch()
        if self.way or time.time() > self.ask_next:
            if (found := self._soap_clients()):
                self._found(found, "soap")
            elif not self.way:
                text = self._fetch(DEVICE_PAGES)
                if not self.way:
                    self.ask_next = time.time() + 3600      # this model does not tell: ask again later
        if self.clients is not None and time.time() - self.clients_ts > 1800:
            self.clients, self.way, self.base, self.richer = None, "", "", None     # it stopped telling: look everywhere again
        return text

    def _report(self) -> None:
        if self.clients is None or self.clients_ts == self.reported or not hasattr(self.ctx, "access_point_read"):  # NetMaster 0.3.0 and later
            return
        self.reported = self.clients_ts
        self.ctx.access_point_read(self.host)
        self.ctx.report_clients([{"mac": c["mac"], "ip": c["ip"], "ssid": c["ssid"], "signal": c["signal"],
                                  "ap_ip": self.host, "ap_conn": c["conn"]} for c in self.clients if c["conn"]])

    def _parse(self, text: str) -> list[tuple[float, str]]:
        me = self.ctx.local_ip or ""
        rows = []
        for line in text.splitlines():
            m = LINE.match(line.strip())
            if not m:
                continue
            if m["msg"] == "remote login" and me and me in m["rest"]:
                continue  # NetMaster's own logins
            try:
                ts = datetime.strptime(m["date"], "%B %d,%Y %H:%M:%S").timestamp()
            except ValueError:
                continue
            rows.append((ts, f"[{m['msg']}]{m['rest']}".strip()))
        return sorted(rows)

    def _handle(self, rows: list[tuple[float, str]]) -> None:
        db = self.ctx.db
        last = float(db.get_meta(self.ctx.meta_key("netgear_last_ts")) or 0)
        first = last == 0
        name = self.ctx.router_name(self.host)
        for ts, msg in rows:
            if ts <= last:
                continue
            self.ctx.add_log(msg, self.host, alarm=not first, ts=ts)
            if first:
                continue
            if msg.startswith("[Initialized") and self.ctx.was_restarted(self.host, ts):
                continue        # NetMaster did it
            if msg.startswith("[Initialized"):
                self.ctx.emit("disruption", "warning", f"{name} restarted",
                              f"The router rebooted at {time.strftime('%H:%M', time.localtime(ts))}.", self.host)
            elif msg.startswith("[Time synchronized") and not any(abs(ts - t) < 120 for t in self.resyncs):
                self.resyncs.append(ts)
        if rows:
            db.set_meta(self.ctx.meta_key("netgear_last_ts"), str(max(last, rows[-1][0])))
        if first:
            self.resyncs = [ts for ts, msg in rows if msg.startswith("[Time synchronized")]
        self.resyncs = [t for t in self.resyncs if time.time() - t < 7 * 86400][-200:]

    async def run(self) -> None:
        side = asyncio.create_task(self._keep_wifi())
        try:
            await self._read_loop()
        finally:
            side.cancel()

    async def _read_loop(self) -> None:
        while True:
            before = self.last_error
            if not self.ready:
                self.last_error = "Set the IP address and password in the module settings"
            else:
                try:
                    self._handle(self._parse(await self.ctx.to_thread(self._read)))
                    self._report()
                    self.ok()
                except Busy as e:
                    self.last_error = str(e)
                except Exception as e:
                    self.error(e)
            if self.last_error != before:
                self.panel_rev += 1         # its row tells
            await self.ctx.sleep(max(60.0, float(self.settings.get("interval_s") or 300)))

    # ---------- the Wi-Fi: what NetMaster's other modules may ask for. All of it blocks, except the questions. ----------
    def _look(self, s: wp.Session) -> None:
        """Reads the Wi-Fi settings, in a login that is already there."""
        self.look_next = time.time() + WIFI_EVERY_S
        try:
            self._keep(wp.Wifi.read(s))
        except Busy:
            raise
        except LookupError as e:
            if not self.radio:              # this model has other pages
                self.look_next = time.time() + 6 * 3600
            self.ctx.log.info("wifi pages: %s", e)
        except (OSError, http.client.HTTPException) as e:
            self.ctx.log.info("wifi pages: %s", e)

    def _keep(self, w: wp.Wifi) -> None:
        radio, told = {b: w.on(b) for b in BANDS}, w.tell()
        if (radio, told) != (self.radio, self.radio_set):
            self.radio, self.radio_set = radio, told
            self.panel_rev += 1

    @contextmanager
    def _login(self):
        """A login for something the user asked for."""
        with self._lock, self._session() as s:
            try:
                yield s
            except LookupError as e:        # a page is not there, or looks different
                self.ctx.log.info("wifi pages: %s", e)
                raise ValueError("NetMaster cannot change this on that router") from None

    def reach(self) -> None:
        """Tries the router right now, so nobody has to wait for the next round after logging out."""
        if not self.ready:
            return
        try:
            with self._login() as s:
                self._look(s)
            self.last_error = None
        except Exception as e:
            self.last_error = str(e) or type(e).__name__
            raise
        finally:
            self.panel_rev += 1

    def _own_wifi(self) -> bool:
        """Is NetMaster's computer itself on Wi-Fi? Then it could not turn the Wi-Fi on again."""
        ip = self.ctx.local_ip
        mac = next((m for m, d in self.ctx.devices().items() if ip and d.get("ip") == ip), "")
        if str((self.ctx.traffic(mac) or {}).get("conn") or "").startswith(("host_", "guest_", "iot_", "wifi")):
            return True
        if sys.platform.startswith("linux"):
            try:
                for line in Path("/proc/net/route").read_text().splitlines()[1:]:
                    f = line.split()
                    if f[1] == "00000000":
                        return Path(f"/sys/class/net/{f[0]}/wireless").exists()
            except (OSError, IndexError):
                pass
        return False

    # "where" tells other modules which of a module's routers it is. Here every router has a module of its own.
    def _mine(self, where: str) -> None:
        if where != self.ctx.device or not self.ready or not self.radio:
            raise ValueError("NetMaster cannot control that router")

    @property
    def name(self) -> str:
        return self.ctx.router_name(self.host)

    def wifi_control(self) -> list[dict]:
        """The routers this module can control: [{"where", "name", "host", "bands": [those that are on]}]."""
        return [{"where": self.ctx.device, "name": self.name, "host": self.host,
                 "bands": [] if self._own_wifi() else [b for b in BANDS if self.radio.get(b)]}] if self.ready and self.radio else []

    def wifi_settings(self) -> list[dict]:
        """The bands that are on and can be tuned, and "all" for the whole router. The same answer as the module TP-Link router gives,
        and "channels": those that can be chosen."""
        known = ("ssid", "channel", "now", "width", "power", "widths", "channels")
        return [{"where": self.ctx.device, "band": b, "name": self.name, "host": self.host, "changed": b in self.was, "widths": [],
                 "more": {k: v for k, v in d.items() if k not in known}} | {k: d.get(k) for k in ("ssid", "channel", "now", "width", "power")}
                | {k: d[k] for k in ("widths", "channels") if k in d}
                for b, d in self.radio_set.items() if self.ready and (self.radio.get(b) or b == "all" and any(self.radio.values()))]

    def tune(self, where: str, band: str, **change: str) -> None:
        """Changes settings, and checks that the router took them and kept everything else."""
        self._mine(where)
        self._tune(band, lambda w: w.wanted(band, change), keep=True)

    def restore(self, where: str, band: str) -> None:
        """Puts back what the router had before the first change."""
        self._mine(where)
        if band in self.was:
            old = {tuple(k.split("/")): v for k, v in self.was[band].items()}
            self._tune(band, lambda w: {k: v for k, v in old.items() if w.raw(*k) != v}, keep=False)
            del self.was[band]
            self._save("wifi_before.json", self.was)

    def _tune(self, band: str, pick, keep: bool) -> None:
        if band not in BANDS and band != "all":
            raise ValueError("NetMaster cannot control that router")
        if self._own_wifi():
            raise ValueError("NetMaster's own computer uses Wi-Fi, so it could lose contact in the middle. Connect it with a cable first.")
        with self.ctx.expect(self.host, "wifi", () if band == "all" else (band,)), self._login() as s:
            w = wp.Wifi.read(s)
            self._keep(w)
            want = pick(w)
            if not want:
                return
            old, rest = {k: w.raw(*k) for k in want}, w.rest(set(want))
            had = self.was.get(band)
            if keep:                        # written first, so a crash cannot lose it
                self.was[band] = {**{"/".join(k): v for k, v in old.items()}, **(had or {})}
                self._save("wifi_before.json", self.was)

            def forget() -> None:
                if keep:
                    self.was.pop(band)
                    if had:
                        self.was[band] = had
                    self._save("wifi_before.json", self.was)
            sent: list[str] = []
            try:
                if self._put(s, want, rest, sent):
                    return
            except Exception:
                if not sent:                # nothing has been changed yet
                    forget()
                    raise
            try:
                back = self._put(s, old, rest, [])
            except Exception as e:
                self.ctx.log.warning("put back %s: %s", band, str(e)[:120])
                back = False
            if not back:
                raise RuntimeError("The router did not accept the change, and it is not certain that everything is as before. Check its Wi-Fi settings.")
            forget()
            raise RuntimeError("The router did not accept the change, so it is as before")

    def _put(self, s: wp.Session, values: dict[tuple[str, str], str], rest: dict[str, str], sent: list[str]) -> bool:
        """Sends the values, one page at a time, and tells whether everything is as it should be. "sent" gets the pages that were sent."""
        for place in dict.fromkeys(p for p, _ in values):
            mine = {f: v for (p, f), v in values.items() if p == place}
            page = wp.ADVANCED if place == "adv" else wp.FRAMES[place]

            def there() -> bool:
                form = wp.Form(s.page(page))
                return all(form.get("h_" + f if f.startswith("w_channel") else f) == v for f, v in mine.items())
            if there():
                continue
            wp.send(s, place, mine)
            sent.append(place)
            if not self._wait(there):
                return False

        def same() -> bool:
            w = wp.Wifi.read(s)
            if all(w.raw(*k) == v for k, v in values.items()) and w.rest(set(values)) == rest:
                self._keep(w)
                return True
            return False
        return self._wait(same)

    @staticmethod
    def _wait(test) -> bool:
        end = time.monotonic() + TUNE_WAIT_S
        while True:
            try:
                if test():
                    return True
            except Busy:                    # somebody else got in: it will not tell us
                return False
            except (OSError, http.client.HTTPException, LookupError):    # it does not answer while the Wi-Fi restarts
                pass
            if time.monotonic() > end:
                return False
            time.sleep(5)

    def _set_radio(self, band: str, on: bool) -> None:
        box, value = f"enable_ap{wp.END[band]}", "enable" if on else "disable"
        try:
            with self._login() as s:
                form = wp.Form(s.page(wp.ADVANCED))
                if on and form.get("wifi_btn_on") == "0":
                    raise ValueError("The Wi-Fi is turned off with the button on the router itself. Press it to turn it on.")
                if form.get(box) != value:
                    wp.send(s, "adv", {box: value})
                    if not self._wait(lambda: wp.Form(s.page(wp.ADVANCED)).get(box) == value):
                        raise RuntimeError("The router did not change the Wi-Fi")
                self.radio = {**self.radio, band: on}
        finally:
            self.panel_rev += 1

    def hold_off(self, where: str, band: str, seconds: float) -> None:
        """Turns a band off; it is turned on again after that time, whatever happens. seconds 0: stays off."""
        self._mine(where)
        if band not in BANDS:
            raise ValueError("NetMaster cannot control that router")
        if self._own_wifi():
            raise ValueError("NetMaster's own computer uses Wi-Fi, so it could not turn it on again. Connect it with a cable first.")
        if seconds:
            self.off_until[band] = time.time() + seconds
            self._save("wifi_off.json", self.off_until)     # before it goes off, so a crash cannot leave it off
        elif self.off_until.pop(band, None):
            self._save("wifi_off.json", self.off_until)
        with self.ctx.expect(self.host, "wifi", (band,), seconds or math.inf):
            self._set_radio(band, False)

    def turn_on(self, where: str, band: str) -> None:
        """Turns a band on. If it fails, it is tried again until it works."""
        if where != self.ctx.device or not self.ready:      # also right after a start, before the pages have been read
            raise ValueError("NetMaster cannot control that router")
        self.off_until[band] = time.time()
        with self.ctx.expect(self.host, "wifi", (band,)):
            self._set_radio(band, True)
        self.off_until.pop(band, None)
        self.radio_error.pop(band, None)
        self._save("wifi_off.json", self.off_until)

    def restart(self, where: str) -> None:
        """Restarts the router."""
        self._mine(where)
        with self.ctx.expect(self.host), self._login() as s:
            wp.restart(s)

    async def _keep_wifi(self) -> None:
        """Turns Wi-Fi on again when its time is up."""
        fails: dict[str, int] = {}
        while True:
            for band in [b for b, t in self.off_until.items() if t <= time.time()] if self.ready else []:
                try:
                    await self.ctx.to_thread(self.turn_on, self.ctx.device, band)
                    fails.pop(band, None)
                except Exception as e:
                    fails[band] = fails.get(band, 0) + 1
                    self.radio_error[band] = str(e) or type(e).__name__
                    self.panel_rev += 1
                    if fails[band] == 6:
                        self.ctx.emit("system", "warning", "Could not turn the Wi-Fi on again", f"{self.name} {BANDS[band]}: {self.radio_error[band]}", self.host)
            await self.ctx.sleep(20 if fails else 2)

    # ---------- its rows and buttons ----------
    def _button(self, aid: str, value: str, label: str, sure: str) -> dict:
        armed = time.time() - self.armed.get(f"{aid}/{value}", 0) < CONFIRM_S
        return {"id": aid, "value": value, "label": sure if armed else label, **({"style": "danger"} if armed else {})}

    @staticmethod
    def _switch(band: str, on: bool, name: str = "") -> dict:
        if on:
            return {"id": "wifi_off", "label": f"Turn off Wi-Fi ({name})" if name else "Turn off", "options": [{"value": f"{band}:{s}", "label": t} for s, t in PERIODS]}
        return {"id": "wifi_on", "value": band, "label": f"Turn on Wi-Fi now ({name})" if name else "Turn on now", "style": "primary"}

    def panel(self) -> dict | None:
        if not self.ready or not self.radio:
            return None
        rows, name = [], self.name
        for band, label in BANDS.items():
            on, until = self.radio[band], self.off_until.get(band)
            value = "on" if on else "off"
            if on and (ch := (self.radio_set.get(band) or {}).get("now")):
                value += f" · channel {ch}"
            if not on and until:
                value += " · " + ("turning on now" if until <= time.time() else f"turns on by itself at {time.strftime('%H:%M:%S', time.localtime(until))}")
            if not on and band in self.radio_error:
                value += f" · {self.radio_error[band]}"
            rows.append({"label": f"{name} {label}", "short": label, "value": value, "state": "up" if on else "degraded" if until else "", "actions": [self._switch(band, on)]})
        bands = {label: {"on": self.radio[b], "channel": (self.radio_set.get(b) or {}).get("now")} for b, label in BANDS.items() if self.radio.get(b) is not None}
        kind = "main router" if self.host == self.ctx.gateway else "access point"
        again = time.time() - self.restarted < 120 and self.ctx.expected(self.host)
        rows.append({"label": name, "value": "restarting, back in about two minutes" if again else self.last_error or kind, "state": "degraded" if self.last_error and not again else "",
                     "actions": [*([{"id": "read_wifi", "label": "Try again"}] if self.last_error and not again else []), self._button("restart", "", "Restart", "Yes, restart it")]})
        return {"panels": [{"id": "wifi-control", "place": "network/wifi", "place_label": "Wi-Fi", "list": "wifi-control", "router": self.host, "bands": bands, "title": "Wi-Fi on and off", "rows": rows,
                            "note": "Devices on a Wi-Fi that is turned off lose contact until it is on again. A restart takes about two minutes, and the main router takes the internet with it."}]}

    def device_actions(self, mac: str, ip: str | None) -> list[dict] | None:
        """The same buttons on the router itself in the device list."""
        if not ip or ip != self.host or not self.ready or not self.radio:
            return None
        return [*(self._switch(b, self.radio[b], name) for b, name in BANDS.items()), self._button("restart", "", "Restart", "Yes, restart it")]

    async def action(self, action_id: str, value: str | None = None) -> str:
        v = value or ""
        if action_id == "read_wifi":
            await self.ctx.to_thread(self.reach)
        elif action_id == "wifi_off":
            band, _, secs = v.partition(":")
            if secs not in [p[0] for p in PERIODS]:
                raise ValueError("Choose how long")
            await self.ctx.to_thread(self.hold_off, self.ctx.device, band, int(secs))
        elif action_id == "wifi_on":
            if v not in BANDS:
                raise ValueError("NetMaster cannot control that router")
            await self.ctx.to_thread(self.turn_on, self.ctx.device, v)
        elif action_id == "restart":
            if time.time() - self.armed.pop("restart/", 0) > CONFIRM_S:
                self.armed["restart/"] = time.time()
            else:
                await self.ctx.to_thread(self.restart, self.ctx.device)
                self.restarted = time.time()
            self.panel_rev += 1
        else:
            raise ValueError("This module has no such action")
        return " "                          # the row shows it

    def status(self) -> dict:
        return {"host": self.host, "name": self.ctx.router_name(self.host),
                "rows": [{"label": "Devices on its Wi-Fi", "value": "the login works, but it does not tell", "state": ""}] if self.clients is None and self.last_ok else [] if self.clients is None else [{"label": "Devices on its Wi-Fi", "value": str(sum(1 for c in self.clients if c["conn"])), "state": "up"}],
                "resyncs_24h": sum(1 for t in self.resyncs if time.time() - t < 86400)}
