"""NETGEAR router log, read from its web page (FW_log.htm)."""
from __future__ import annotations

import base64
import html
import http.client
import http.cookiejar
import re
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime

from netmaster.sdk import Busy, ModuleBase

LINE = re.compile(r"^\[(?P<msg>.+?)\](?P<rest>.*?)\s+\w+day, (?P<date>\w+ \d+,\d{4} \d\d:\d\d:\d\d)\s*$")

MAC = re.compile(r"\b(?:[0-9A-F]{2}[:-]){5}[0-9A-F]{2}\b", re.I)
IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
DEVICE_PAGES = ("DEV_devices.htm", "DEV_device.htm", "DEV_device_info.htm", "DEV_device_dual_band.htm", "DEV_show_device.htm")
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

    def _fetch(self, pages: tuple[str, ...] = ()) -> str:
        user, pw = self.settings.get("username") or "admin", self.settings.get("password") or ""
        auth = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

        def get(path: str) -> tuple[int, str]:
            req = urllib.request.Request(f"http://{self.host}/{path}",
                                         headers={"Authorization": auth, "User-Agent": "NetMaster"})
            try:
                with opener.open(req, timeout=15) as r:
                    return r.status, r.read().decode("utf-8", "replace")
            except urllib.error.HTTPError as e:
                return e.code, ""
        mine = False  # only log out if we got in ourselves, otherwise we could log out whoever is logged in
        try:
            for _ in range(3):  # the first request gives 401 + a session cookie
                status, body = get("FW_log.htm")
                if status == 200:
                    break
            if status != 200:
                raise RuntimeError(f"Login failed (HTTP {status}): check the password")
            m = re.search(r"<textarea[^>]*>(.*?)</textarea>", body, re.S | re.I)
            if not m:
                raise Busy("Paused: someone is logged in to the router's web page")
            mine = True
            for page in pages:
                status, body = get(page)
                if status == 200 and (found := page_clients(body)):
                    self._found(found, page)
                    break
            return m.group(1)
        finally:
            if mine:
                get("LGO_logout.htm")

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
        while True:
            if not self.host or not self.settings.get("password"):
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
            await self.ctx.sleep(max(60.0, float(self.settings.get("interval_s") or 300)))

    def status(self) -> dict:
        return {"host": self.host, "name": self.ctx.router_name(self.host),
                "rows": [{"label": "Devices on its Wi-Fi", "value": "the login works, but it does not tell", "state": ""}] if self.clients is None and self.last_ok else [] if self.clients is None else [{"label": "Devices on its Wi-Fi", "value": str(sum(1 for c in self.clients if c["conn"])), "state": "up"}],
                "resyncs_24h": sum(1 for t in self.resyncs if time.time() - t < 86400)}
