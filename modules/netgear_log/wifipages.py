"""The Wi-Fi pages in a NETGEAR router: reads them, and fills in and sends them the way a browser does.

The router only has web forms, and each form saves everything it holds. So a page is always fetched again just before
a change, one thing is changed in it, and the whole form is sent back."""
from __future__ import annotations

import base64
import http.client
import http.cookiejar
import re
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

from netmaster.sdk import Busy

TAKEN = "Paused: someone is logged in to the router's web page"
WHOLE, ADVANCED, STATUS = "WLG_dualband_idx.htm", "WLG_dualband_adv.htm", "RST_status.htm"
FRAMES = {"2g": "WLG_2g_wireless2.htm", "5g": "WLG_5g_wireless2.htm"}
END = {"2g": "", "5g": "_an"}       # the 5 GHz fields have the same names with this after
# our name -> (the page, its field). "{e}" is END. Names with "all_" are for the whole router.
FIELDS = {"channel": ("frame", "w_channel{e}"), "width": ("frame", "opmode{e}"), "modern": ("frame", "opmode{e}"),
          "power": ("adv", "wifi_power_percent{p}"), "rts": ("adv", "rts{e}"), "frag": ("adv", "frag{e}"),
          "all_mu_mimo": ("adv", "mumimo_enable"), "all_airtime": ("adv", "airtimefairness_enable"), "all_beamforming": ("adv", "beamfromaing_enable")}
POWER = {"high": "100", "middle": "50", "low": "25"}
SAFE = ("WPA2-PSK", "AUTO-PSK")     # with other kinds of encryption the pages look different
# The 5 GHz channels follow the rules the page itself has for each region
NO_LOW = ("Korea", "Taiwan", "Middle East (Algeria/Syria/Yemen)", "Middle East (Iran/Lebanon/Qatar)")
NO_HIGH = ("Africa", "Europe", "India", "Israel", "Japan", "Middle East (Algeria/Syria/Yemen)", "Middle East (Turkey/Egypt/Tunisia/Kuwait)",
           "Middle East (United Arab Emirates)", "Russia", "Rusia")


class Session:
    """One login to the router's web page. It lets one person in at a time, so it is always left again, and only if it was ours."""

    def __init__(self, host: str, user: str, password: str):
        self.host, self.mine, self.log = host, False, ""
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def __enter__(self) -> "Session":
        for _ in range(3):      # the first request gives 401 + a session cookie
            status, body = self.get("FW_log.htm")
            if status == 200:
                break
        if status != 200:
            raise RuntimeError(f"Login failed (HTTP {status}): check the password")
        m = re.search(r"<textarea[^>]*>(.*?)</textarea>", body, re.S | re.I)
        if not m:
            raise Busy(TAKEN)
        self.mine, self.log = True, m[1]
        return self

    def __exit__(self, *_) -> None:
        if self.mine:
            try:
                self.get("LGO_logout.htm")
            except (OSError, http.client.HTTPException):    # it is restarting, which also ends the login
                pass

    def get(self, path: str, data: bytes | None = None, referer: str = "") -> tuple[int, str]:
        req = urllib.request.Request(f"http://{self.host}/{path}", data, {"Authorization": self.auth, "User-Agent": "NetMaster",
                                                                         **({"Referer": f"http://{self.host}/{referer}"} if referer else {})})
        try:
            with self.opener.open(req, timeout=15) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, ""

    def page(self, path: str) -> str:
        """A page that must be there."""
        for _ in range(3):      # after a restart of its Wi-Fi the router may want the login again
            status, body = self.get(path)
            if status != 401:
                break
        if status == 200 and len(body) < 2000 and "401_" in body:
            self.mine = False
            raise Busy(TAKEN)
        if status != 200:
            raise LookupError(f"{path.partition('&')[0]}: HTTP {status}")
        return body

    def send(self, form: "Form", fields: list[tuple[str, str]], page: str) -> None:
        """Sends a form. Its answer says nothing and may be lost, since the router restarts its Wi-Fi: look afterwards instead."""
        try:
            self.get(form.action, urllib.parse.urlencode(fields).encode(), page)
        except (OSError, http.client.HTTPException):
            pass


class Form(HTMLParser):
    """The first form on a page, as a browser would show and send it. The router's pages keep the value of a visible
    field "x" in a hidden field "h_x"; the page's own script copies between them, and so does this."""

    def __init__(self, page: str):
        super().__init__()
        self.source, self.action, self.fields, self._select, self._in = page, "", [], None, False
        self.feed(page)
        self.close()
        for f in self.fields:
            self._show(f)

    def handle_starttag(self, tag: str, attrs: list) -> None:
        a = {k: v or "" for k, v in attrs}
        if tag == "form" and not self.action:
            self.action, self._in = a.get("action", ""), True
        elif not self._in:
            return
        elif tag in ("input", "select") and a.get("name"):
            f = {"name": a["name"], "type": "select" if tag == "select" else a.get("type", "text").lower(), "value": a.get("value", ""),
                 "on": "checked" in a, "off": "disabled" in a, "options": []}
            if tag == "select":
                f["value"], self._select = "", f
            self.fields.append(f)
        elif tag == "option" and self._select is not None:
            self._select["options"].append(a.get("value", ""))
            if "selected" in a or len(self._select["options"]) == 1:
                self._select["value"] = a.get("value", "")

    def handle_endtag(self, tag: str) -> None:
        if tag == "select":
            self._select = None
        elif tag == "form":
            self._in = False

    def _find(self, name: str) -> list[dict]:
        return [f for f in self.fields if f["name"] == name]

    def _show(self, f: dict) -> None:
        kept = next((h["value"] for h in self._find("h_" + f["name"]) if h["type"] == "hidden"), "")
        if not kept:
            return
        if f["type"] == "checkbox":
            f["on"] = kept == "enable"
        elif f["type"] == "radio":
            f["on"] = f["value"] == kept
        elif f["type"] == "select" and (not f["options"] or kept in f["options"]):
            f["value"] = kept

    def has(self, name: str) -> bool:
        return bool(self._find(name))

    def get(self, name: str) -> str:
        """A field's value; "enable" or "disable" for a box to tick."""
        for f in self._find(name):
            if f["type"] == "checkbox":
                return "enable" if f["on"] else "disable"
            if f["type"] != "radio" or f["on"]:
                return f["value"]
        return ""

    def options(self, name: str) -> list[str]:
        return next((f["options"] for f in self._find(name)), [])

    def set(self, name: str, value: str) -> None:
        for f in self._find(name):
            if f["type"] == "checkbox":
                f["on"] = value == "enable"
            elif f["type"] == "radio":
                f["on"] = f["value"] == value
            else:
                f["value"] = value

    def drop(self, pattern: str) -> None:
        """Fields the page's script has greyed out: a browser does not send them."""
        for f in self.fields:
            if f["type"] != "hidden" and re.fullmatch(pattern, f["name"]):
                f["off"] = True

    def filled(self, button: str = "") -> list[tuple[str, str]]:
        """What a browser sends when that button is pressed."""
        for f in self.fields:
            if f["type"] == "hidden" and f["name"].startswith("h_") and (seen := self._find(f["name"][2:])) and seen[0]["type"] in ("select", "checkbox", "radio"):
                f["value"] = self.get(f["name"][2:])
        return [(f["name"], f["value"]) for f in self.fields if not f["off"] and
                (f["type"] in ("hidden", "text", "password", "select") or f["type"] in ("checkbox", "radio") and f["on"]
                 or f["type"] == "submit" and f["name"] == button)]


def _number(channel: str) -> str:
    return str(int(channel)) if channel.isdigit() and int(channel) else "auto"


class Wifi:
    """The Wi-Fi settings as the pages tell them."""

    def __init__(self, frames: dict[str, Form], adv: Form, status: str = ""):
        self.frames, self.adv = frames, adv
        if not all(f.has(f"opmode{END[b]}") and f.has(f"h_w_channel{END[b]}") for b, f in frames.items()) or not (adv.has("h_enable_ap") and adv.has("h_enable_ap_an")):
            raise LookupError("other Wi-Fi pages")
        region = re.search(r">\s*Region\s*</B>\s*</TD>\s*<TD[^>]*>(.*?)</TD>", status, re.S | re.I)
        self.region = re.sub(r"<[^>]+>", "", region[1]).strip() if region else ""
        # "8", or "p(44)+d(48)" for two channels used as one: the first is the main one. 2.4 GHz comes first.
        said = re.findall(r">\s*Channel\s*</B>\s*</TD>\s*<TD[^>]*>(.*?)</TD>", status, re.S | re.I)
        self.using = {b: int(m[0]) for b, t in zip(FRAMES, said) if (m := re.search(r"\d+", re.sub(r"<[^>]+>", "", t)))}

    @classmethod
    def read(cls, s: Session) -> "Wifi":
        adv = Form(s.page(ADVANCED))        # a model with other pages stops here, after one question
        return cls({b: Form(s.page(p)) for b, p in FRAMES.items()}, adv, s.page(STATUS))

    def on(self, band: str) -> bool:
        return self.adv.get(f"enable_ap{END[band]}") == "enable" and not self.locked

    @property
    def locked(self) -> bool:
        """Whether the button on the router itself has turned the Wi-Fi off."""
        return self.adv.get("wifi_btn_on") == "0"

    def field(self, name: str, band: str) -> tuple[str, str]:
        where, field = FIELDS[name]
        return band if where == "frame" else "adv", field.format(e=END.get(band, ""), p="1" if band == "5g" else "")

    def form(self, place: str) -> Form:
        return self.adv if place == "adv" else self.frames[place]

    def raw(self, place: str, field: str) -> str:
        return self.form(place).get("h_" + field if field.startswith("w_channel") else field)

    def modes(self, band: str) -> tuple[dict[str, str], str]:
        """({width: the router's word for it}, its word for the old 54 Mbit/s Wi-Fi). Both as the page offers them, narrowest first."""
        have = self.frames[band].options(f"opmode{END[band]}")
        old = have[0] if band == "2g" and have[:1] == ["54"] else ""
        rest = have[1:] if old else have
        return (dict(zip(("20", "40", "80"), rest)) if len(rest) in ((2,) if band == "2g" else (1, 2, 3)) else {}), old

    def channels(self, band: str) -> list[str]:
        """Those that can be chosen there. None while it is linked to another access point by radio: that link would break."""
        f = self.frames[band]
        if "enable" in (f.get("h_wds"), f.get("h_wds_enable_an")):
            return []
        if band == "2g":
            return [str(c) for c in range(1, 12)]
        if not self.region:
            return []
        out = [] if self.region in NO_LOW else [36, 40, 44, 48]
        if self.region == "Europe" and f.get("dfs_ch_enable") == "1":
            out += [52, 56, 60, 64, 100, 104, 108, 112]
        return [str(c) for c in out + ([] if self.region in NO_HIGH else [149, 153, 157, 161])]

    def tell(self) -> dict[str, dict]:
        """{band: settings by NetMaster's names}. Band "all" is for the whole router."""
        out: dict[str, dict] = {}
        for band, f in self.frames.items():
            modes, old = self.modes(band)
            mode, percent = f.get(f"opmode{END[band]}"), self.raw(*self.field("power", band))
            channel = _number(self.raw(*self.field("channel", band)))
            out[band] = {"ssid": f.get(f"ssid{END[band]}"), "channel": channel,
                         "now": self.using.get(band) if channel == "auto" else int(channel),
                         "channels": self.channels(band), "widths": list(modes),
                         "width": "20" if old and mode == old else next((w for w, m in modes.items() if m == mode), None),
                         "power": ("high" if int(percent) > 75 else "middle" if int(percent) > 25 else "low") if percent.isdigit() else None,
                         **({"modern": "off" if mode == old else "on"} if old and modes else {}),
                         **{k: v for k in ("rts", "frag") if (v := self.raw(*self.field(k, band)))}}
        whole = {k: {"enable": "on", "disable": "off"}[self.raw(*self.field(k, "all"))] for k in FIELDS if k.startswith("all_") and self.adv.has("h_" + FIELDS[k][1])}
        return {**out, **({"all": whole} if whole else {})}

    def wanted(self, band: str, change: dict[str, str]) -> dict[tuple[str, str], str]:
        """{(page, field): value} for what differs from now. ValueError when the router does not offer it."""
        now, out = self.tell().get(band, {}), {}
        for name, value in change.items():
            if name not in now or (name.startswith("all_")) != (band == "all"):
                raise ValueError("NetMaster cannot change this on that router")
            if now[name] == value and not (name == "width" and now.get("modern") == "off"):
                continue
            place = self.field(name, band)
            if name == "channel":
                word = value if value in now["channels"] else "0" if value == "auto" and now["channels"] else ""
            elif name in ("width", "modern"):
                if name == "modern" and "width" in change:
                    continue                # a width is always the newer Wi-Fi
                word = self.modes(band)[0].get(value if name == "width" else "20" if value == "on" else "", "")
            elif name == "power":
                word = POWER.get(value, "") if POWER.get(value) in self.adv.options(place[1]) else ""
            elif name in ("rts", "frag"):
                word = value if value == "2346" or name == "rts" and value == "2347" else ""
            else:
                word = {"on": "enable", "off": "disable"}.get(value, "")
            if not word:
                raise ValueError("The router cannot be set like that")
            out[place] = word
        return out

    def rest(self, but: set[tuple[str, str]]) -> dict[str, str]:
        """Everything that must be the same after a change: who may join the networks, and the rest of the advanced page."""
        out = {f"{b}.{n}": f.get(n + END[b]) for b, f in self.frames.items() for n in ("ssid", "passphrase", "h_security_type", "h_ssid_bc")}
        return out | {f"adv.{f['name']}": self.adv.get(f["name"]) for f in self.adv.fields
                      if f["type"] in ("select", "checkbox", "text") and ("adv", f["name"]) not in but}


def send(s: Session, place: str, values: dict[str, str]) -> None:
    """Changes those fields on one page and saves it, with everything else as it is right now. An error means nothing was sent."""
    if place == "adv":
        form = Form(s.page(ADVANCED))
        _ready(form)
        if form.get("enable_other_mode") == "enable":       # it borrows another router's Wi-Fi: more fields, other rules
            raise ValueError("NetMaster cannot change this on that router")
        for k, v in values.items():
            form.set(k, v)
        for box, fields in (("bridge_Assign", r"bridge_(ether|Mask|Gateway)\d"), ("bridge_DNSAssign", r"bridge_P?DAddr\d")):
            if form.get(box) == "enable":
                form.drop(fields)
        if re.search(r'var wps_mode = "disabled"', form.source):
            form.drop(r"pin_enable|wps_auto_lockdown|max_pin_failed|wsc_config(_an)?")
        form.set("save_only", "0")
        return s.send(form, form.filled("Apply"), ADVANCED)
    # the page for both bands has a page of its own inside it for each band, and its script gathers their fields
    form = Form(s.page(WHOLE))
    _ready(form)
    inner = {}
    for band, page in FRAMES.items():
        src = re.search(r'<iframe[^>]*\bsrc="(%s[^"]*)"' % re.escape(page), form.source, re.I)
        if not src:
            raise LookupError("other Wi-Fi pages")
        inner[band] = Form(s.page(src[1]))
        _ready(inner[band])
    sure = all(f.get(f"h_security_type{END[b]}") in SAFE and f.get(f"ssid{END[b]}") and len(f.get(f"passphrase{END[b]}")) >= 8 for b, f in inner.items())
    if not sure or form.get("h_ssid_class") == "guest" or form.get("h_WRegion") in ("", "0"):
        raise ValueError("NetMaster cannot change this on that router")
    for k, v in values.items():
        inner[place].set(k, v)
        inner[place].set("h_" + k, v)
    for band, f in inner.items():
        e = END[band]
        f.filled()
        for to, box in ((f"h_enable_ap{e}", f"enable_bssid{e}"), (f"h_ssid_bc{e}", f"ssid_bc{e}"), *([("h_enable_bss_coexist", "enable_bss_coexist")] if band == "2g" else [])):
            form.set(to, "enable" if f.get(box) == "enable" else "")
        for name in ("ssid", "h_w_channel", "h_opmode", "h_security_type", "passphrase", "h_ssidSelect"):
            form.set(name + e, f.get(name + e))
        channel = _number(f.get(f"h_w_channel{e}"))
        form.set(f"h_w_channel{e}", "0" if channel == "auto" else channel)
        form.set(f"load_{band}_frame", FRAMES[band])
    if inner["2g"].get("h_security_type") == "AUTO-PSK" and inner["2g"].get("h_opmode") != "54":
        form.set("warn_wpawpa2", "1")
    s.send(form, [*form.filled(), ("WRegion", form.get("h_WRegion"))], WHOLE)


def restart(s: Session) -> None:
    form = Form(s.page(STATUS))
    if form.get("todo") != "reboot":
        raise ValueError("NetMaster cannot restart that router")
    s.mine = False              # it is going down, and the login with it
    s.send(form, form.filled("Reboot"), STATUS)


def _ready(form: Form) -> None:
    if not form.action:
        raise LookupError("other Wi-Fi pages")
    if form.get("show_wps_alert") not in ("", "0"):
        raise RuntimeError("The router is connecting a new device with WPS. Try again in two minutes.")
