"""Service status: do the services you depend on work (Swish, banks, Google, Microsoft, Facebook ...)?

Two sources, both free and without an account:
  * the service's own status page, read as data (never by picking text out of a web page)
  * a check from home: does the service's start page answer at all? Only the first line of the answer is read.

Most Swedish banks have no status page of their own. Swish lists them on its page, so for a bank the official
part is about Swish payments at that bank, and the check from home covers the bank's own site.

A service is made of parts: what its status page lists, and its addresses that are checked from home. You follow
the whole service, or only the parts you choose.
"""
from __future__ import annotations

import asyncio
import gzip
import http.client
import io
import ipaddress
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from netmaster.sdk import ModuleBase

SWISH, BANKID = "https://status.swish.nu", "https://status.bankid.com"
GOOGLE, SEARCH = "https://www.google.com/appsstatus/dashboard", "https://status.search.google.com"
MICROSOFT, META = "https://status.cloud.microsoft", "https://metastatus.com"
BANKS, OTHER = "Banks and payments", "Other services"

WEB, APP, MEDIA, IBANK = "Website", "App", "Pictures and video", "Internet bank"
SWISH_NAMES = {"Private": "Private payments", "Business (& Business App)": "Business payments", "Commerce": "Payments in shops and online",
               "Payout": "Payouts from companies", "Recurring Payments": "Recurring payments", "Recurring Consent creation": "Approving recurring payments",
               "Payment History": "Payment history", "Private Payment Request": "Payment requests"}

# id: (name, group, status page, what to look for there, addresses checked from home, followed from the start)
CATALOG = {
    "swish": ("Swish", BANKS, SWISH, {"skip_group": "Ecosystem", "main": ["Private"], "names": SWISH_NAMES}, "www.swish.nu", True),
    "bankid": ("BankID", BANKS, BANKID, {"names": {"Usage BankID / Användning BankID": "BankID"}}, "www.bankid.com", True),
    "swedbank": ("Swedbank", BANKS, SWISH, {"bank": "Swedbank"}, {"www.swedbank.se": WEB, "online.swedbank.se": IBANK}, True),
    "seb": ("SEB", BANKS, SWISH, {"bank": "SEB"}, {"seb.se": WEB, "id.seb.se": IBANK}, True),
    "nordea": ("Nordea", BANKS, SWISH, {"bank": "Nordea"}, {"www.nordea.se": WEB, "netbank.nordea.se": IBANK}, True),
    "handelsbanken": ("Handelsbanken", BANKS, SWISH, {"bank": "Handelsbanken"}, {"www.handelsbanken.se": WEB, "secure.handelsbanken.se": IBANK}, True),
    "danskebank": ("Danske Bank", BANKS, SWISH, {"bank": "Danske Bank"}, "danskebank.se", True),
    "lansforsakringar": ("Länsförsäkringar", BANKS, SWISH, {"bank": "Länsförsäkringar"}, "www.lansforsakringar.se", True),
    "skandia": ("Skandia", BANKS, SWISH, {"bank": "Skandiabanken"}, "www.skandia.se", True),
    "ica": ("ICA Banken", BANKS, SWISH, {"bank": "ICA Banken"}, "www.icabanken.se", True),
    "sbab": ("SBAB", BANKS, "", {}, "www.sbab.se", False),
    "sparbankensyd": ("Sparbanken Syd", BANKS, SWISH, {"bank": "Sparbanken Syd"}, "www.sparbankensyd.se", False),
    "marginalen": ("Marginalen Bank", BANKS, SWISH, {"bank": "Marginalen Bank"}, "www.marginalen.se", False),
    "svea": ("Svea Bank", BANKS, SWISH, {"bank": "Svea Bank"}, "www.svea.com", False),
    "alandsbanken": ("Ålandsbanken", BANKS, SWISH, {"bank": "Ålandsbanken"}, "www.alandsbanken.se", False),
    "northmill": ("Northmill Bank", BANKS, SWISH, {"bank": "Northmill Bank"}, "www.northmill.com", False),
    "lunar": ("Lunar", BANKS, SWISH, {"bank": "Lunar"}, "www.lunar.app", False),
    "klarna": ("Klarna", BANKS, SWISH, {"bank": "Klarna Bank"}, "www.klarna.com", False),
    "avanza": ("Avanza", BANKS, "", {}, "www.avanza.se", False),
    "nordnet": ("Nordnet", BANKS, "", {}, "www.nordnet.se", False),
    "gsearch": ("Google Search", "Google", SEARCH, {"products": ["Serving"]}, "www.google.com", True),
    "gphotos": ("Google Photos", "Google", "", {}, "photos.google.com", True),
    "gdrive": ("Google Drive", "Google", GOOGLE, {"products": ["Google Drive", "Google Docs", "Google Sheets", "Google Slides"]}, "drive.google.com", True),
    "gmail": ("Gmail", "Google", GOOGLE, {"products": ["Gmail"]}, "mail.google.com", True),
    "gcalendar": ("Google Calendar", "Google", GOOGLE, {"products": ["Google Calendar"]}, "calendar.google.com", False),
    "gmeet": ("Google Meet", "Google", GOOGLE, {"products": ["Google Meet"]}, "meet.google.com", False),
    "office": ("Microsoft Office", "Microsoft", MICROSOFT, {"workloads": ["M365Consumer", "OfficeOnlineConsumer"]}, "www.office.com", True),
    "outlook": ("Outlook.com", "Microsoft", MICROSOFT, {"workloads": ["Outlook.com"]}, "outlook.live.com", True),
    "onedrive": ("OneDrive", "Microsoft", MICROSOFT, {"workloads": ["OneDriveConsumer"]}, "onedrive.live.com", False),
    "facebook": ("Facebook", "Meta", META, {"orgs": ["meta", "facebook-login"]},
                 {"www.facebook.com": WEB, "graph.facebook.com": APP, "static.xx.fbcdn.net": MEDIA}, True),
    "messenger": ("Facebook Messenger", "Meta", META, {"orgs": ["messenger"]},
                  {"www.messenger.com": WEB, "graph.facebook.com": APP}, True),
    "instagram": ("Instagram", "Meta", META, {"orgs": ["ig-messenger"]},
                  {"www.instagram.com": WEB, "i.instagram.com": APP, "static.cdninstagram.com": MEDIA}, True),
    "claude": ("Claude Chat", OTHER, "https://status.claude.com", {"only": ["claude.ai"]}, "claude.ai", True),
    "claudecode": ("Claude Code", OTHER, "https://status.claude.com",
                   {"only": ["Claude Code", "Claude API (api.anthropic.com)"]}, {"api.anthropic.com": "Server"}, True),
    "github": ("GitHub", OTHER, "https://www.githubstatus.com",
               {"main": ["Git Operations", "API Requests", "Issues", "Pull Requests"]}, "github.com", True),
}
GROUPS = [BANKS, "Google", "Microsoft", "Meta", OTHER]
UP, BAD, DOWN, MAINT, UNKNOWN = "up", "degraded", "down", "maintenance", "unknown"
TEXT = {UP: "Working", BAD: "Problems", DOWN: "Outage", MAINT: "Maintenance", UNKNOWN: "Unknown"}
RANK = {DOWN: 3, BAD: 2, MAINT: 1, UNKNOWN: 0, UP: 0}
COMPONENT = {"operational": UP, "degraded_performance": BAD, "partial_outage": BAD, "major_outage": DOWN, "under_maintenance": MAINT}
NO_ANSWER = "Does not answer from your home"
PROBE_FAILS = 2       # misses in a row before the check from home counts
SILENT_S = 7200
RECHECK_S = 60        # a new problem is looked at again this soon
KEEP_LOG = 20
MAX_PAGES = 20
MAX_PARTS = 100
MAX_BYTES = 5_000_000


def clean(text, n: int = 200) -> str:
    text = " ".join(re.sub(r"<[^>]+>|\*\*", " ", str(text or "")).split())
    return text if len(text) <= n else text[:n - 1] + "…"


# ---------- reading the status pages: each returns {part id: {"name", "state", "msg", "main"}} ----------
# "main" is a part that takes the whole service down with it. "*" is the page's own summary, for the whole service.
def part(name: str, state: str, msg: str = "", main: bool = True) -> dict:
    return {"name": clean(name, 80), "state": state, "msg": msg if state not in (UP, UNKNOWN) else "", "main": main}


def read_statuspage(d: dict, want: dict) -> dict:
    comps = [c for c in d["components"] if isinstance(c, dict)]
    groups = {c["id"]: c.get("name", "") for c in comps}
    group = lambda c: groups.get(c.get("group_id"), "")
    incidents = [i for i in d.get("incidents") or [] if i.get("impact") != "none"]
    text = lambda i: clean(f"{i.get('name', '')}. {(i.get('incident_updates') or [{}])[0].get('body', '')}")
    if bank := want.get("bank"):
        mine = [c for c in comps if c.get("name") == bank and group(c) == "Ecosystem"]
    else:
        mine = [c for c in comps if not c.get("group") and c.get("status") in COMPONENT
                and not str(c.get("name")).startswith("Visit ")   # a link, not a part
                and not (want.get("skip_group") and group(c) == want["skip_group"])
                and (not want.get("only") or c.get("name") in want["only"])]
    count = Counter(c.get("name") for c in mine)
    main = set(want.get("main") or []) & set(count)
    out = {}
    for c in mine[:MAX_PARTS]:
        name = "Swish payments" if bank else (want.get("names") or {}).get(c["name"], c["name"])
        if count[c["name"]] > 1 and group(c):
            name = f"{group(c)}: {name}"
        msg = next((text(i) for i in incidents if c["id"] in {x.get("id") for x in i.get("components") or []}), "")
        out[c["id"]] = part(name, COMPONENT.get(c.get("status"), UNKNOWN), msg, not main or c["name"] in main)
    if want.get("custom"):   # an address the user added: the page's own summary
        state = {"none": UP, "minor": BAD, "major": BAD, "critical": DOWN, "maintenance": MAINT}.get(d["status"].get("indicator"), UNKNOWN)
        out["*"] = part("", state, text(incidents[0]) if incidents else "")
    return out


def read_google(d: list, want: dict) -> dict:
    out = {}
    for n, name in enumerate(want["products"]):
        worst = part("Google Search" if name == "Serving" else name, UP, "", n == 0)
        for i in d:
            state = {"SERVICE_OUTAGE": DOWN, "SERVICE_DISRUPTION": BAD}.get(i.get("status_impact"))
            if not i.get("end") and state and RANK[state] > RANK[worst["state"]] and name in {p.get("title") for p in i.get("affected_products") or []}:
                worst.update(state=state, msg=clean(i.get("external_desc")))
        out[name] = worst
    return out


def read_microsoft(d: list, want: dict) -> dict:
    out = {}
    for x in d:
        if (key := x.get("ServiceWorkloadName")) in want["workloads"]:
            state = {"Operational": UP, "Available": UP, "Service restored": UP, "Unknown": UNKNOWN, "": UNKNOWN, None: UNKNOWN}.get(x.get("Status"), BAD)
            out[key] = part(x.get("ServiceDisplayName") or key, state, clean(x.get("Title") or x.get("Message")))
    return out


def read_meta(d: list, want: dict) -> dict:
    """Meta only reports about its tools for companies, so this is a clue and never an outage on its own."""
    out = {}
    for o in d:
        if o.get("id") in want["orgs"]:
            said = [str(x.get("status")) for x in o.get("services") or []]
            out[o["id"]] = part(o.get("name", ""), BAD if any("disruptions" in x for x in said)
                                else UP if any(x in ("No known issues", "Resolved") for x in said) else UNKNOWN)
    return out


def judge(parts: dict, chosen: set | None) -> tuple[str, list, str]:
    """What the status page says about a service, or about the chosen parts of it: (state, affected parts, message)."""
    mine = {k: p for k, p in parts.items() if k != "*" and (chosen is None or k in chosen)}
    hit = [p for p in mine.values() if p["state"] in (BAD, DOWN, MAINT)]
    states = {p["state"] for p in mine.values()}
    if chosen is None and "*" in parts:
        state = parts["*"]["state"]
    elif any(p["state"] == DOWN and (p["main"] or chosen is not None) for p in mine.values()):
        state = DOWN
    else:
        state = BAD if states & {BAD, DOWN} else MAINT if MAINT in states else UP if UP in states else UNKNOWN
    if state in (UP, UNKNOWN):
        return state, [], ""
    msg = next((p["msg"] for p in hit if p["msg"]), "") or (parts["*"]["msg"] if chosen is None and "*" in parts else "")
    return state, list(dict.fromkeys(p["name"] for p in hit)), msg


SOURCES = {GOOGLE: ("/incidents.json", read_google), SEARCH: ("/incidents.json", read_google),
           MICROSOFT: ("/api/posts/m365Consumer", read_microsoft), META: ("/data/orgs.json", read_meta)}
STATUSPAGE = ("/api/v2/summary.json", read_statuspage)


class Module(ModuleBase):
    def __init__(self, ctx, settings, meta):
        super().__init__(ctx, settings, meta)
        self.panel_rev = 1
        self.now: dict[str, dict] = {}       # service id -> {"state", "parts", "msg", "url"}
        self.offline = False
        self.checked = 0.0
        self._cache: dict[str, tuple[dict, object]] = {}   # address -> (headers for "only if changed", answer)
        self._parts: dict[str, dict] = {}    # service id -> what its status page said last, part by part
        self._home: dict[str, bool | None] = {}   # address -> did it answer the last time
        self._fails: dict[str, int] = {}     # address -> misses in a row
        self._quiet: set[str] = set()        # the choice of parts changed: no alert for what that alone changes
        self._open = ""                      # the service whose parts are being chosen
        self._silent: dict[str, float] = {}  # service id -> when its status page stopped answering
        self._pending: dict[str, str] = {}   # service id -> a new state seen once
        self._lock = asyncio.Lock()
        self._wake = asyncio.Event()
        self._file = ctx.data_dir / "state.json"
        self.st = {"on": {}, "parts": {}, "told": {}, "log": []}
        try:
            old = json.loads(self._file.read_text("utf-8"))
            self.st.update({k: old[k] for k in self.st if isinstance(old.get(k), type(self.st[k]))})
        except (OSError, ValueError, AttributeError):
            pass

    def save(self) -> None:
        try:
            tmp = self._file.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.st), "utf-8")
            tmp.replace(self._file)
        except OSError:
            self.ctx.log.warning("could not save the state")

    # ---------- what to follow ----------
    def pages(self) -> dict:
        out = {}
        for part in re.split(r"[,;\n]", str(self.settings.get("pages") or "")):
            m = re.match(r"\s*(.*?)\s*=?\s*(https?://[^\s/]+)\S*\s*$", part)
            if m:
                name = clean(m[1], 40) or m[2].split("://")[1]
                out[f"page:{name.lower()}"] = (name, OTHER, m[2], {"custom": True}, "", True)
        return dict(list(out.items())[:MAX_PAGES])

    def followed(self) -> dict:
        return {**{k: v for k, v in CATALOG.items() if self.st["on"].get(k, v[5])}, **self.pages()}

    @staticmethod
    def hosts(v: tuple) -> dict:
        """Address -> what it is."""
        return v[4] if isinstance(v[4], dict) else {v[4]: WEB} if v[4] else {}

    def chosen(self, k: str) -> set | None:
        """The chosen parts of a service. None = the whole service."""
        c = self.st["parts"].get(k)
        return set(c) if isinstance(c, list) and c else None

    def watched(self, k: str, v: tuple) -> dict:
        """The addresses to check from home."""
        c = self.chosen(k)
        return {h: n for h, n in self.hosts(v).items() if c is None or f"home:{h}" in c} if self.settings.get("probe", True) else {}

    def all_parts(self, k: str, v: tuple) -> dict:
        """Part id -> (name, state, checked from home)."""
        out = {}
        if self.settings.get("probe", True):
            seen = self.watched(k, v)
            for h, n in self.hosts(v).items():
                ok = self._home.get(h) if h in seen else None
                out[f"home:{h}"] = (n, UP if ok else BAD if ok is False and self._fails.get(h, 0) >= PROBE_FAILS else UNKNOWN, True)
        return {**out, **{i: (p["name"], p["state"], False) for i, p in self._parts.get(k, {}).items() if i != "*"}}

    # ---------- asking (blocking) ----------
    def _read(self, base: str) -> object:
        """The answer of a status page as data. Asks only for changes when the page supports it."""
        url = base + SOURCES.get(base, STATUSPAGE)[0]
        have, data = self._cache.get(url, ({}, None))
        req = urllib.request.Request(url, headers={"User-Agent": "NetMaster", "Accept": "application/json", "Accept-Encoding": "gzip", **have})
        try:
            with urllib.request.urlopen(req, timeout=15, context=self._tls) as r:
                raw = r.read(MAX_BYTES)
                if r.headers.get("Content-Encoding") == "gzip":
                    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as z:
                        raw = z.read(MAX_BYTES)
                data = json.loads(raw)
                have = {h: r.headers[k] for h, k in (("If-None-Match", "ETag"), ("If-Modified-Since", "Last-Modified")) if r.headers.get(k)}
                self._cache[url] = (have, data)
        except urllib.error.HTTPError as e:
            if e.code != 304 or data is None:
                raise
        return data

    def _official(self, base: str, wants: dict) -> dict:
        try:
            data = self._read(base)
        except Exception as e:
            self.ctx.log.info("no answer from %s: %s", base, e)
            return {k: {} for k in wants}
        out = {}
        for k, want in wants.items():
            try:
                out[k] = SOURCES.get(base, STATUSPAGE)[1](data, want)
            except Exception as e:   # the page has changed its format
                self.ctx.log.info("%s: not understood: %s", base, e)
                out[k] = {}
        return out

    def _probe(self, host: str) -> bool | None:
        """Does it answer? True, False, or None when the name is blocked at home (an ad blocker, for example)."""
        conn = None
        try:
            ips = {a[4][0] for a in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
            if all(not ipaddress.ip_address(i.split("%")[0]).is_global for i in ips):
                return None
            conn = http.client.HTTPSConnection(host, timeout=10, context=self._tls)
            conn.request("GET", "/", headers={"User-Agent": "NetMaster", "Accept": "text/html"})
            return conn.getresponse().status < 500   # "not allowed" and "moved" are answers too
        except (OSError, http.client.HTTPException, ValueError):
            return False
        finally:
            if conn:
                conn.close()

    def ask(self, items: dict, hosts: set) -> tuple[dict, dict]:
        self._tls = ssl.create_default_context()
        bases: dict[str, dict] = {}
        for k, v in items.items():
            if v[2]:
                bases.setdefault(v[2], {})[k] = v[3]
        with ThreadPoolExecutor(4) as pool:   # a few at a time: gentle on a small computer
            official = [pool.submit(self._official, b, w) for b, w in bases.items()]
            probes = {h: pool.submit(self._probe, h) for h in hosts}
            found = {k: r for f in official for k, r in f.result().items()}
            return found, {h: f.result() for h, f in probes.items()}

    # ---------- judging ----------
    async def check(self) -> bool:
        """One round. True when something should be looked at again soon."""
        async with self._lock:
            items = self.followed()
            watched = {k: self.watched(k, v) for k, v in items.items()}
            found, probes = await self.ctx.to_thread(self.ask, items, {h for w in watched.values() for h in w})
            heard = any(p["state"] != UNKNOWN for ps in found.values() for p in ps.values())
            groups: dict[str, bool] = {}
            for k, v in items.items():
                for h in watched[k]:
                    if probes.get(h) is not None:
                        g = v[1] if v[1] != BANKS else k
                        groups[g] = groups.get(g, False) or probes[h]
            missed = sum(1 for ok in groups.values() if not ok)
            # nothing official answers and most of the rest is silent too: that is our own connection
            self.offline = bool(items) and not heard and (not groups or missed * 2 > len(groups))
            if self.offline:
                self.now, self._pending = {}, {}
                self.redraw()
                raise RuntimeError("Your own internet seems to be down, so the services cannot be checked")
            self._home = probes
            self._fails = {h: self._fails.get(h, 0) + 1 for h, ok in probes.items() if ok is False}
            new = {}
            for k, v in items.items():
                if found.get(k):
                    self._parts[k] = found[k]
                chosen, home = self.chosen(k), watched[k]
                state, parts, msg = judge(found.get(k, {}), chosen)
                if state != UNKNOWN:
                    self._silent.pop(k, None)
                if len([p for p in found.get(k, {}) if p != "*"]) == 1 and parts == [v[0]]:
                    parts = []   # the name says it already
                silent = [n for h, n in home.items() if self._fails.get(h, 0) >= PROBE_FAILS]
                answers = [probes.get(h) for h in home]
                official = state in (BAD, DOWN)
                if silent and official and silent[0] == next(iter(home.values())):
                    state = DOWN
                elif silent and not official and state != MAINT:
                    state, parts = BAD, [NO_ANSWER] + (silent if len(self.hosts(v)) > 1 else [])
                elif state == UNKNOWN and any(answers):
                    # a status page that went silent does not mean that the problem it told us about is over
                    since = self._silent.setdefault(k, time.time())
                    told = self.st["told"].get(k)
                    if not (told and not told.get("probe") and time.time() - since < SILENT_S):
                        state = UP
                first = next(iter(self.hosts(v)), "")
                new[k] = {"state": state, "parts": parts, "msg": msg, "url": v[2] or (f"https://{first}" if first else ""),
                          "probe": any(answers) if any(a is not None for a in answers) else None, "home": bool(silent and not official)}
            self.now, self.checked = new, time.time()
            again = self.tell(items) or any(n == 1 for n in self._fails.values())
            self.ok()
            self.redraw()
            return again

    def tell(self, items: dict) -> bool:
        """Alerts for what changed. A new state must be seen twice in a row."""
        told, pending, news, changed = self.st["told"], {}, {}, False
        for k in [k for k in told if k not in items]:
            told.pop(k)
            self._end(k)
            changed = True
        for k, s in self.now.items():
            state, old = s["state"], (told.get(k) or {}).get("state", UP)
            if k in self._quiet and state != UNKNOWN:
                self._quiet.discard(k)
                changed = True
                if state in (UP, MAINT):
                    told.pop(k, None)
                    self._end(k)
                else:
                    self.note(k, s, items)
                continue
            if state in (UNKNOWN, MAINT) or state == old:
                continue
            if self._pending.get(k) != state:
                pending[k] = state
                continue
            changed = True
            if state == UP:
                told.pop(k)
                self._end(k)
            else:
                self.note(k, s, items)
                if old == DOWN:
                    continue   # better, but not over: no alert of its own
            news.setdefault(state, []).append(k)
        self._pending = pending
        for state, ks in news.items():
            self.emit(state, ks, items)
        if changed:
            self.st["log"] = self.st["log"][:KEEP_LOG]
            self.save()
        return bool(pending)

    def note(self, k: str, s: dict, items: dict) -> None:
        """Remember a problem: that it is known, and in the list of the latest problems."""
        self.st["told"][k] = {"state": s["state"], "probe": s["home"]}
        row = next((x for x in self.st["log"] if x["id"] == k and not x.get("end")), None)
        if row:
            row["state"] = DOWN if DOWN in (row["state"], s["state"]) else s["state"]
        else:
            self.st["log"].insert(0, {"id": k, "name": items[k][0], "state": s["state"], "start": int(time.time())})

    def _end(self, k: str) -> None:
        for x in self.st["log"]:
            if x["id"] == k and not x.get("end"):
                x["end"] = int(time.time())

    def emit(self, state: str, ks: list, items: dict) -> None:
        one = len(ks) == 1
        names = ", ".join(items[k][0] for k in ks[:6]) + (" …" if len(ks) > 6 else "")
        what = {DOWN: "has an outage" if one else "have an outage", BAD: "has problems" if one else "have problems",
                UP: "works again" if one else "work again"}[state]
        lines = [] if state == UP else [x for k in ks for x in self.now[k]["parts"][:5]] + [self.now[k][f] for f in ("msg", "url") for k in ks]
        self.ctx.emit("disruption", "info" if state == UP else "warning", f"Service status: {names} {what}",
                      "\n".join(list(dict.fromkeys(x for x in lines if x))[:8]), f"cloud_status:{ks[0]}",
                      kind={DOWN: "cloud_service_down", BAD: "cloud_service_warn", UP: "cloud_service_up"}[state])

    async def run(self) -> None:
        while True:
            try:
                wait = max(2.0, float(self.settings.get("interval_min") or 5)) * 60
            except (TypeError, ValueError):
                wait = 300.0
            self._wake.clear()
            try:
                if await self.check():
                    wait = RECHECK_S
            except RuntimeError as e:
                self.error(str(e))
                wait = RECHECK_S
            except Exception as e:
                self.ctx.log.warning("check failed: %r", e)
                self.error("The services could not be checked")
            try:
                await asyncio.wait_for(self._wake.wait(), wait)
            except asyncio.TimeoutError:
                pass

    async def action(self, action_id: str, value: str | None = None) -> str:
        if action_id == "check":
            if await self.check():
                self._wake.set()
            return f"Checked {len(self.now)} services."
        if action_id in ("parts", "part_add", "part_drop", "part_only", "part_all"):
            return self.choose(action_id, str(value or ""))
        if action_id not in ("follow", "unfollow") or value not in CATALOG:
            raise ValueError("This module has no such action")
        self.st["on"][value] = action_id == "follow"
        self.save()
        self.redraw()
        self._wake.set()
        return "Done"

    def choose(self, what: str, value: str) -> str:
        """The buttons for the parts of a service. The value is the service, or the service|the part."""
        k, _, pid = value.partition("|")
        items = self.followed()
        if k not in items:
            raise ValueError("This module has no such action")
        if what == "parts":
            self._open = "" if self._open == k else k
            self.redraw()
            return " "   # nothing to say: the list shows it
        every = set(self.all_parts(k, items[k]))
        have = self.chosen(k)
        now = every if have is None else have
        if what != "part_all" and pid not in every:
            raise ValueError("This module has no such action")
        now = {"part_all": every, "part_only": {pid}, "part_add": now | {pid}, "part_drop": now - {pid}}[what]
        if not now & every:
            raise ValueError("At least one part must be followed. You can stop following the whole service instead.")
        if every <= now:
            self.st["parts"].pop(k, None)
        else:
            self.st["parts"][k] = sorted(now)
        self._quiet.add(k)
        self._pending.pop(k, None)
        self.save()
        self.redraw()
        self._wake.set()
        return " "   # nothing to say: the list shows it

    # ---------- showing ----------
    def redraw(self) -> None:
        self.panel_rev += 1

    def row(self, k: str, v: tuple) -> dict:
        s = self.now.get(k)
        if not s:
            return {"key": k, "label": v[0], "value": "Unknown" if self.offline else "Checking…", "state": ""}
        value = TEXT[s["state"]]
        if s["parts"]:
            value += "".join(f" · {x}" for x in s["parts"][:6])
        elif s["state"] == UP and s["probe"] is None and self.watched(k, v):
            value += " · Blocked in your own network"
        if (c := self.chosen(k)) is not None:
            every = self.all_parts(k, v)
            value += f" · {len(c & set(every))} of {len(every)} parts"
        r = {"key": k, "label": v[0], "value": value, "state": {MAINT: "degraded", UNKNOWN: ""}.get(s["state"], s["state"])}
        if s["state"] in (BAD, DOWN, MAINT):
            r["detail"] = "\n".join(x for x in (s["msg"], s["url"]) if x)
        return r

    def summary(self) -> tuple[str, str]:
        if self.offline:
            return "", "Your own internet seems to be down"
        if not self.now:
            return "", "Checking…"
        states = [s["state"] for s in self.now.values()]
        n = sum(1 for s in states if s in (BAD, DOWN))
        if n:
            return DOWN if DOWN in states else BAD, f"{n} of {len(states)} with problems"
        unknown = states.count(UNKNOWN)
        return UP, f"{len(states) - unknown} of {len(states)} work" if unknown else f"All {len(states)} work"

    def panel(self) -> dict:
        items = self.followed()
        state, text = self.summary()
        rows = [{"label": "Status", "value": text, "state": state}]
        all_rows = {k: self.row(k, v) for k, v in items.items()}
        bad = [k for k in items if self.now.get(k, {}).get("state") in (BAD, DOWN, MAINT)]
        rows += [all_rows[k] for k in sorted(bad, key=lambda k: -RANK[self.now[k]["state"]])]
        sections = []
        for g in GROUPS:
            mine = [k for k, v in items.items() if v[1] == g]
            if mine:
                n = sum(1 for k in mine if k in bad)
                sections.append({"id": g.lower().replace(" ", "_"), "title": g, "badge": f"{n} of {len(mine)} with problems" if n else str(len(mine)),
                                 "rows": [all_rows[k] for k in mine],
                                 **({"note": "For a bank, the official status is about Swish payments. NetMaster also checks that the bank's site answers."} if g == BANKS else {})})
        log = [{"key": f"log{x['start']}{x['id']}", "label": x["name"], "state": "",
                "value": f"{TEXT[x['state']]} · {time.strftime('%Y-%m-%d %H:%M', time.localtime(x['start']))} · "
                         + (self.span(x["end"] - x["start"]) if x.get("end") else "still going on")} for x in self.st["log"]]
        sections.append({"id": "log", "title": "Latest problems", "badge": str(len(log)), "rows": log, **({} if log else {"note": "None so far."})})
        return {"panels": [{"id": "main", "title": "Service status", "rows": rows, "sections": sections,
                            "link": {"tab": "settings", "label": "Choose services", "panel": "choose"}}, self.choose_panel(items)]}

    def choose_panel(self, items: dict) -> dict:
        """Under Settings → Modules: which services, and which parts of them, to follow."""
        every, sections = {**CATALOG, **self.pages()}, []
        for g in GROUPS:
            mine = {k: v for k, v in every.items() if v[1] == g}
            sections.append({"id": "choose_" + g.lower().replace(" ", "_"), "title": g, "badge": f"{sum(k in items for k in mine)} of {len(mine)} followed",
                             "rows": [r for k, v in mine.items() for r in self.choice(k, v, k in items)]})
        return {"id": "choose", "tab": "settings", "title": "Choose services", "open": True, "sections": sections,
                "note": "Follow a whole service or only parts of it. Add other status pages in the field below."}

    def choice(self, k: str, v: tuple, on: bool) -> list:
        """The rows of a service in the list where you choose: the service, and its parts when they are shown."""
        parts, c = self.all_parts(k, v) if on else {}, self.chosen(k)
        acts = []
        if len(parts) > 1:
            acts.append({"id": "parts", "label": "Hide parts" if self._open == k else "Choose parts", "value": k})
        if k in CATALOG:
            acts.append({"id": "unfollow", "label": "Stop following", "value": k} if on else {"id": "follow", "label": "Follow", "value": k, "style": "primary"})
        value = "Not followed" if not on else "Followed" if c is None else f"{len(c & set(parts))} of {len(parts)} parts"
        rows = [{"key": f"c{k}", "label": v[0], "value": value, "state": UP if on else "", "actions": acts}]
        if self._open != k or len(parts) < 2:
            return rows
        if c is not None:
            rows[0]["actions"].insert(1, {"id": "part_all", "label": "Follow all parts", "value": k})
        now = set(parts) if c is None else c & set(parts)
        for pid, (name, state, home) in parts.items():
            val, got = f"{k}|{pid}", pid in now
            b = []
            if got and len(now) > 1:
                b = [{"id": "part_only", "label": "Only this", "value": val}, {"id": "part_drop", "label": "Leave out", "value": val}]
            elif not got:
                b = [{"id": "part_add", "label": "Include", "value": val, "style": "primary"}]
            words = ["Followed" if got else "Not followed"] + ([TEXT[state]] if state != UNKNOWN else []) + (["Checked from your home"] if home else [])
            rows.append({"key": f"c{val}", "label": name, "value": " · ".join(words), "sub": True, "actions": b,
                         "state": "" if not got else {MAINT: BAD, UNKNOWN: ""}.get(state, state)})
        return rows

    @staticmethod
    def span(s: int) -> str:
        return f"{max(1, round(s / 60))} min" if s < 5400 else f"{round(s / 3600)} h"

    def status(self) -> dict:
        state, text = self.summary()
        items = self.followed()
        out = [{"name": "Service status", "url": "", "state": state or UNKNOWN, "value": text, "detail": "", "since": None, "ms": None, "error": None}]
        for k, s in self.now.items():
            if k in items and s["state"] in (BAD, DOWN):
                out.append({"name": items[k][0], "url": s["url"], "state": s["state"], "value": TEXT[s["state"]], "detail": " · ".join(s["parts"][:6]),
                            "since": None, "ms": None, "error": None})
        return {"services": out[:12]}
