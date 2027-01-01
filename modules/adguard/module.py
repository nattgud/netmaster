"""AdGuard Home: which sites each device looks up, what was blocked, alerts for suspicious
lookups, and your own block/allow rules.

Alerts are about risk, not about novelty: a site is never an alert just because it is new. Names that
do not exist (NXDOMAIN, reserved endings such as .invalid) are left out; each new site is checked once
against Cloudflare's malware filter and its age in the public domain registry (RDAP), and the addresses
a name points to against Spamhaus' list of criminal networks. Light on purpose: one small download a
day, and a few lookups an hour for sites the home has never used before.

Works with a stand-alone AdGuard Home and with the Home Assistant add-on (use the add-on's
address and your Home Assistant login).
"""
from __future__ import annotations

import base64
import bisect
import ipaddress
import json
import math
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

from netmaster.sdk import ModuleBase, http_get

SCHEMA = """
CREATE TABLE IF NOT EXISTS dnsq(
    hour REAL NOT NULL,
    ip TEXT NOT NULL,
    domain TEXT NOT NULL,
    n INTEGER NOT NULL,
    blocked INTEGER NOT NULL,
    PRIMARY KEY(hour, ip, domain)
);
CREATE TABLE IF NOT EXISTS dns_rep(
    domain TEXT PRIMARY KEY,
    blocked INTEGER,
    registered REAL,
    cf_ts REAL,
    rd_ts REAL
);
CREATE TABLE IF NOT EXISTS dns_alerted(
    dev TEXT NOT NULL,
    domain TEXT NOT NULL,
    kind TEXT NOT NULL,
    ts REAL NOT NULL,
    PRIMARY KEY(dev, domain, kind)
);
"""


# ---------- suspicious domains ----------
SLD = {"co", "com", "net", "org", "gov", "ac", "edu", "or", "ne", "go"}


class Suffixes:
    """The Public Suffix List says where a name's owner begins: bank.co.uk, kalle.github.io, x.duckdns.org.
    About 10 000 short rules in three sets; one lookup per label of a name."""

    def __init__(self):
        self.rules: set[str] = set()
        self.wild: set[str] = set()
        self.exc: set[str] = set()
        self.hosted: set[str] = set()  # endings of shared platforms (cloudfront.net, github.io): names below are handed out

    def load(self, text: str) -> None:
        rules, wild, exc, hosted, private = set(), set(), set(), set(), False
        for line in text.splitlines():
            r = line.strip().split(" ")[0].lower()
            if "===BEGIN PRIVATE DOMAINS===" in line:
                private = True
            if not r or r.startswith("//"):
                continue
            kind = r[0] if r[0] == "!" else "*" if r.startswith("*.") else ""
            r = r[1:] if kind == "!" else r[2:] if kind == "*" else r
            try:
                r = r.encode("idna").decode("ascii")  # names in DNS are in punycode (xn--...)
            except UnicodeError:
                continue
            (exc if kind == "!" else wild if kind == "*" else rules).add(r)
            if private and kind != "!":
                hosted.add(r)
        if len(rules) > 1000:
            self.rules, self.wild, self.exc, self.hosted = rules, wild, exc, hosted

    def is_hosted(self, base: str) -> bool:
        """A name a platform handed out (d2x9k.cloudfront.net, abc.vercel.app), not a domain someone registered."""
        p = base.split(".")
        return any(".".join(p[i:]) in self.hosted for i in range(1, len(p)))

    def base(self, name: str) -> str:
        p = name.split(".")
        if not self.rules:  # until the list is downloaded: the usual two levels (co.uk and the like: three)
            return ".".join(p[-3:]) if len(p) >= 3 and p[-2] in SLD and len(p[-1]) == 2 else ".".join(p[-2:])
        n = 1  # an unknown ending counts as one label
        for i in range(len(p)):
            tail = ".".join(p[i:])
            if tail in self.exc:
                n = len(p) - i - 1
                break
            if tail in self.rules or (i + 1 < len(p) and ".".join(p[i + 1:]) in self.wild):
                n = len(p) - i
                break
        return ".".join(p[-(n + 1):]) if len(p) > n else name


SUFFIXES = Suffixes()


def base_domain(name: str) -> str:
    """The registered domain: www.google.co.uk -> google.co.uk, a.b.example.com -> example.com,
    kalle.github.io -> kalle.github.io."""
    return SUFFIXES.base(name)


# Endings that never exist on the internet: tests ("this-url-does-not-exist-....invalid"), the home network,
# reverse lookups. Lookups of these say nothing about a device's safety.
RESERVED_TLD = {"invalid", "test", "example", "localhost", "local", "lan", "home", "internal", "intranet", "corp",
                "private", "localdomain", "arpa", "router", "onion"}


def real_name(name: str) -> bool:
    """A name that can exist on the internet (not a single word, not a reserved ending, not an IP address)."""
    if "." not in name or name.rsplit(".", 1)[-1] in RESERVED_TLD:
        return False
    try:
        ipaddress.ip_address(name)
        return False
    except ValueError:
        return True


class NetList:
    """Spamhaus DROP: networks run by criminals (hijacked or used only for spam and malware). About 1 800
    ranges, searched with bisect."""

    def __init__(self):
        self.starts: list[int] = []
        self.rows: list[tuple[int, int, str]] = []

    def load(self, text: str) -> None:
        rows = []
        for line in text.splitlines():
            try:
                cidr = json.loads(line).get("cidr")
                net = ipaddress.ip_network(cidr, strict=False) if cidr else None
            except (ValueError, AttributeError):
                continue
            if net and net.version == 4:
                rows.append((int(net.network_address), int(net.broadcast_address), cidr))
        if rows:
            rows.sort()
            self.rows, self.starts = rows, [r[0] for r in rows]

    def find(self, ip: str) -> str | None:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if a.version != 4:
            return None
        i = bisect.bisect_right(self.starts, int(a)) - 1
        return self.rows[i][2] if i >= 0 and self.rows[i][1] >= int(a) else None


DROP = NetList()


class Registries:
    """IANA's list of which registry answers RDAP questions for each ending (Verisign for .com, ...). Asking the
    registry directly; rdap.org, which only forwards, allows just a few questions in a row."""

    def __init__(self):
        self.rows: dict[str, str] = {}

    def load(self, text: str) -> None:
        rows = {}
        for tlds, urls in json.loads(text).get("services") or []:
            url = next((u for u in urls if u.startswith("https://")), urls[0] if urls else "")
            for t in tlds:
                rows[t.lower()] = url if url.endswith("/") else url + "/"
        if rows:
            self.rows = rows

    def url(self, base: str) -> str | None:
        u = self.rows.get(base.rsplit(".", 1)[-1])
        return f"{u}domain/{base}" if u else None


REGISTRIES = Registries()


# Top-level domains often used for spam and malware (cheap or free to register).
SHADY_TLD = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "click", "country", "kim", "work", "rest",
             "cam", "loan", "bid", "win", "icu", "cyou", "buzz", "monster", "sbs", "cfd"}
PATTERNS = [
    (re.compile(r"((^|\.)(xmr|monero)[.-]|nanopool\.|minexmr\.|2miners\.|nicehash\.|f2pool\.|ethermine\.|hashvault\.|moneroocean\.|supportxmr\.|c3pool\.|herominers\.)"),
     "warning", "a cryptocurrency mining pool", "Mining on a home device is almost always malware using your electricity."),
    (re.compile(r"(duckdns\.org|no-ip\.|noip\.|ddns\.net|dyndns|hopto\.org|zapto\.org|serveo\.net|ngrok)"),
     "notice", "a dynamic-DNS or tunnel service", "Used by home servers, but also by malware to reach its owner. Fine if you set it up yourself."),
    (re.compile(r"(\.onion$|tor2web|torproject\.org)"),
     "notice", "the Tor network", "Fine if someone uses Tor Browser on purpose; strange for a smart-home device."),
]


def _entropy(s: str) -> float:
    return -sum(c / len(s) * math.log2(c / len(s)) for c in (s.count(x) for x in set(s)))


def looks_random(base: str) -> bool:
    """A generated name (as malware makes to find its server), e.g. lkssnqrfogwrln.com or xkq7zj3pq9w.com, but not
    words run together (fbthirdpartypixel, privacy-mgmt). One part of at least 10 characters with five consonants
    in a row (or five and hardly any vowels), or with letters and digits mixed back and forth."""
    label = base.split(".")[0]
    if label.startswith("xn--"):
        return False
    for part in label.split("-"):
        if len(part) < 10:
            continue
        run = max((len(r) for r in re.findall(r"[bcdfghjklmnpqrstvwxz]+", part)), default=0)
        vowels = sum(ch in "aeiouy" for ch in part) / len(part)
        if run >= 7 or (run >= 5 and vowels < 0.15):  # words run together (strengthsfinder) reach 5-6
            return True
        if sum(1 for x, y in zip(part, part[1:]) if x.isdigit() != y.isdigit()) >= 4 and _entropy(part) >= 3.2:
            return True
    return False


class Module(ModuleBase):
    PAGE = 1000
    MAX_PAGES = 20

    QUIET_MAX = 25        # at most this many sites a week = a "quiet" device (smart-home gadgets)
    LEARN_S = 3 * 86400   # how long we learn what a device usually contacts

    # Each new site is looked up once, a few per round, so Home Assistant and the services never notice.
    CF_URL = "https://security.cloudflare-dns.com/dns-query"  # Cloudflare's resolver that blocks malware
    CF_PER_ROUND, RDAP_PER_ROUND = 8, 2
    CF_AGAIN_S = 7 * 86400          # a site may turn bad later: ask Cloudflare again after a week
    TODO_MAX = 3000
    YOUNG_D = 30                    # a domain younger than this is a strong sign (malware uses fresh domains)
    NX_RANDOM = 8                   # this many random names that do not exist within an hour = malware hunting its server
    LISTS = (("public_suffix_list.dat", "https://publicsuffix.org/list/public_suffix_list.dat", 30 * 86400, SUFFIXES),
             ("drop_v4.json", "https://www.spamhaus.org/drop/drop_v4.json", 86400, DROP),
             ("rdap_dns.json", "https://data.iana.org/rdap/dns.json", 30 * 86400, REGISTRIES))

    # Several AdGuard servers see the same devices, so what is known about the sites is shared between them.
    _alerted: set[tuple] | None = None          # (device MAC, site, kind) already told about, kept in the database
    _known: dict[str, set[str]] | None = None
    _since: dict[str, float] = {}
    rep: dict[str, dict] | None = None          # site -> {"blocked", "registered", "cf_ts", "rd_ts"}, from dns_rep
    _loaded: dict[str, float] = {}

    def __init__(self, ctx, settings, meta):
        super().__init__(ctx, settings, meta)
        self.db = ctx.db
        self.url = (settings.get("url") or "").strip().rstrip("/")
        self._last_ts = float(self.db.get_meta(ctx.meta_key("adguard_last_ts")) or 0)
        self._ctx = ssl.create_default_context()
        if not settings.get("verify_tls", True):   # e.g. the Home Assistant add-on's own certificate
            self._ctx.check_hostname = False
            self._ctx.verify_mode = ssl.CERT_NONE
        with self.db._lock, self.db._conn:
            self.db._conn.executescript(SCHEMA)
        self.online = bool(settings.get("check_online", True))
        self.todo: dict[str, list] = {}           # site -> [(ip, name, ips)] waiting for its lookups
        self.geo: dict[str, str] = {}             # flagged address -> "country · owner"
        self.ip_hits: list[tuple] = []            # (ip, name, address, network) waiting for the owner lookup
        self.nx: dict[str, dict[str, float]] = {} # device -> random names that did not exist -> when
        self._rd_pause = 0.0
        self._lists_ts = 0.0
        self.checked = 0

    @property
    def enabled(self) -> bool:
        return bool(self.url)

    def _get(self, path: str, body: dict | None = None) -> dict:
        user, pw = self.settings.get("username") or "", self.settings.get("password") or ""
        auth = base64.b64encode(f"{user}:{pw}".encode()).decode()
        headers = {"Authorization": f"Basic {auth}", "User-Agent": "NetMaster"}
        data = None
        if body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        req = urllib.request.Request(self.url + path, data=data, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=20, context=self._ctx) as r:
                raw = r.read()
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as e:
            if e.code == 401:
                raise RuntimeError("Login refused: check the username and password") from None
            raise

    @staticmethod
    def _ts(s: str) -> float:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()

    def _fetch(self) -> list[tuple[float, str, str, bool]]:
        """New lookups since last time. AdGuard lists newest first, so page backwards until we reach the last one."""
        rows, older = [], None
        for _ in range(self.MAX_PAGES):
            q = {"limit": self.PAGE}
            if older:
                q["older_than"] = older
            d = self._get("/control/querylog?" + urllib.parse.urlencode(q))
            items = d.get("data") or []
            done = False
            for it in items:
                ts = self._ts(it["time"])
                if ts <= self._last_ts:
                    done = True
                    break
                name = (it.get("question") or {}).get("name", "").rstrip(".").lower()
                if name:
                    ips = [a.get("value") for a in it.get("answer") or [] if a.get("type") in ("A", "AAAA") and a.get("value")]
                    rows.append((ts, it.get("client", ""), name, str(it.get("reason", "")).startswith("Filtered"),
                                 str(it.get("reason", "")), str(it.get("status") or "NOERROR"), ips))
            older = d.get("oldest")
            if done or not items or not older or not self._last_ts:
                break  # the first time: only the latest page
        return rows

    def _store(self, rows) -> None:
        agg: dict[tuple, list[int]] = {}
        for ts, ip, name, blocked, *_ in rows:
            if name.rsplit(".", 1)[-1] in ("invalid", "test", "example"):
                continue  # test names that never exist would only clutter the device's list
            a = agg.setdefault((ts - ts % 3600, ip, name), [0, 0])
            a[0] += 1
            a[1] += blocked
        self.db.execute("INSERT INTO dnsq(hour, ip, domain, n, blocked) VALUES (?,?,?,?,?) "
                        "ON CONFLICT(hour, ip, domain) DO UPDATE SET n = n + excluded.n, blocked = blocked + excluded.blocked",
                        [(h, ip, dom, n, b) for (h, ip, dom), (n, b) in agg.items()])
        self._last_ts = max(r[0] for r in rows)
        self.db.set_meta(self.ctx.meta_key("adguard_last_ts"), str(self._last_ts))

    async def run(self) -> None:
        while True:
            if not self.url:
                self.last_error = "Set the AdGuard Home address in the module settings"
            else:
                try:
                    if time.time() - self._lists_ts > 3600:
                        self._lists_ts = time.time()
                        await self.ctx.to_thread(self._refresh_lists)
                    rows = await self.ctx.to_thread(self._fetch)
                    if rows:
                        try:
                            self._check(rows)
                        except Exception:
                            self.ctx.log.exception("AdGuard check failed")
                        self._store(rows)
                    if self.todo or self.ip_hits:
                        done = await self.ctx.to_thread(self._lookups)
                        try:
                            self._after_lookups(done)
                        except Exception:
                            self.ctx.log.exception("AdGuard site check failed")
                    self.ok()
                except Exception as e:
                    self.error(e)
                try:
                    with self.db._lock, self.db._conn:
                        self.db._conn.execute("DELETE FROM dnsq WHERE hour < ?", (time.time() - 30 * 86400,))
                except Exception:
                    pass
            await self.ctx.sleep(max(15.0, float(self.settings.get("interval_s") or 60)))

    # ---------- alerts ----------
    def _once(self, ip: str, base: str, kind: str) -> bool:
        """True the first time a device does this with a site; never again for that device, also after restarts
        and when it gets another IP address."""
        if self._alerted is None:
            Module._alerted = {(r["dev"], r["domain"], r["kind"]) for r in self.db.query("SELECT dev, domain, kind FROM dns_alerted")}
        key = (self._dev(ip)[0], base, kind)
        if key in self._alerted:
            return False
        self._alerted.add(key)
        self.db.execute("INSERT OR IGNORE INTO dns_alerted(dev, domain, kind, ts) VALUES (?,?,?,?)", [key + (time.time(),)])
        return True

    def _dev(self, ip: str) -> tuple[str, str]:
        return self.ctx.device_by_ip(ip)

    def _load_known(self) -> None:
        """Which sites each device contacted in the last 30 days, and since when we have data for it."""
        Module._known, Module._since = {}, {}
        for r in self.db.query("SELECT ip, domain, MIN(hour) AS first FROM dnsq GROUP BY ip, domain"):
            self._known.setdefault(r["ip"], set()).add(base_domain(r["domain"]))
            self._since[r["ip"]] = min(self._since.get(r["ip"], r["first"]), r["first"])

    def _quiet(self, ip: str) -> bool:
        if time.time() - self._since.get(ip, time.time()) < self.LEARN_S:
            return False
        week = self.db.query("SELECT domain FROM dnsq WHERE ip = ? AND hour >= ?", (ip, time.time() - 7 * 86400))
        return len({base_domain(r["domain"]) for r in week}) <= self.QUIET_MAX

    def _alert(self, ip: str, sev: str, title: str, detail: str) -> None:
        mac, _ = self._dev(ip)
        self.ctx.emit("security", sev, title, detail, mac)

    def _check(self, rows) -> None:
        if self._known is None:
            self._load_known()
        if self.rep is None:
            Module.rep = {r["domain"]: dict(r) for r in self.db.query("SELECT * FROM dns_rep")}
        for ts, ip, name, blocked, reason, status, ips in sorted(rows):
            if not real_name(name):
                continue  # tests and the home network's own names: never a sign of anything
            base = base_domain(name)
            _, dev = self._dev(ip)
            if reason in ("FilteredSafeBrowsing", "FilteredParental") and self._once(ip, base, "sb"):
                self._alert(ip, "warning", f"{dev} tried to reach a dangerous site",
                            f"{name} is on AdGuard's list of malware and phishing sites and was blocked. "
                            "If nobody clicked a strange link, the device may be infected.")
            for rx, sev, what, why in PATTERNS:
                if sev == "warning" and rx.search(name) and self._once(ip, base, what):
                    self._alert(ip, sev, f"{dev} contacted {what}", f"{name}. {why}")
            if status == "NXDOMAIN":
                self._nx_random(ip, dev, name, base, ts)
            known = self._known.setdefault(ip, set())
            known.add(base)
            self._since.setdefault(ip, ts)
            if blocked or status != "NOERROR":
                continue  # blocked by AdGuard or does not exist: nothing was reached
            for a in ips:
                net = DROP.find(a)
                if net and (self._dev(ip)[0], a, "drop") not in (self._alerted or set()):
                    self.ip_hits.append((ip, name, a, net))
            r = self.rep.get(base)
            if self.online and self._needs(r):
                waiting = self.todo.setdefault(base, [])
                if len(waiting) < 4 and all(w[0] != ip for w in waiting):
                    waiting.append((ip, name))
                if len(self.todo) > self.TODO_MAX:
                    self.todo.pop(next(iter(self.todo)))
            else:
                self._judge(ip, name, base, r)

    def _needs(self, r: dict | None) -> bool:
        return (not r or not r.get("cf_ts") or time.time() - r["cf_ts"] > self.CF_AGAIN_S or not r.get("rd_ts"))

    def _nx_random(self, ip: str, dev: str, name: str, base: str, ts: float) -> None:
        """Many random-looking names that do not exist, from one device within an hour: malware trying generated
        names until it finds its control server. One such name means nothing (browsers do it too)."""
        if not looks_random(base) or SUFFIXES.is_hosted(base):
            return
        seen = self.nx.setdefault(ip, {})
        seen[base] = ts
        for b in [b for b, t in seen.items() if t < ts - 3600]:
            del seen[b]
        if len(seen) >= self.NX_RANDOM and self._once(ip, time.strftime("%Y-%m-%d"), "nx"):
            self._alert(ip, "warning", f"{dev} looked up many random-looking sites",
                        f"In an hour it looked up {len(seen)} names that do not exist, for example {name}. Malware generates "
                        "names like this to find its control server. Check the device with Investigate and an antivirus scan.")

    def _judge(self, ip: str, name: str, base: str, r: dict | None) -> None:
        """Alert only when something points to risk. A new site that is harmless only shows in the device's list."""
        _, dev = self._dev(ip)
        r = r or {}
        if any(sev == "warning" and rx.search(name) for rx, sev, _, _ in PATTERNS):
            return  # already told (a mining pool)
        if r.get("blocked") and self._once(ip, base, "cf"):
            self._alert(ip, "warning", f"{dev} contacted a dangerous site: {base}",
                        f"{name} is on Cloudflare's list of malware and phishing sites, and the device reached it. If "
                        "nobody clicked a strange link, the device may be infected: check it with Investigate and an "
                        "antivirus scan, and block the site.")
            return
        score, why = 0, []
        if r.get("registered"):
            days = int((time.time() - r["registered"]) // 86400)
            if days < self.YOUNG_D:
                score += 3 if days < 7 else 2
                why.append("registered today" if days < 1 else "registered 1 day ago" if days == 1
                           else f"registered {days} days ago")
        if looks_random(base) and not SUFFIXES.is_hosted(base):
            score += 2
            why.append("the name looks randomly generated")
        tld = base.rsplit(".", 1)[-1]
        if tld in SHADY_TLD:
            score += 1
            why.append(f".{tld} is a cheap domain ending often used for spam and malware")
        for rx, sev, what, _ in PATTERNS:
            if sev != "warning" and rx.search(name):
                score += 1
                why.append(f"it is {what}")
        if score and self._quiet(ip):
            score += 1
            why.append("this device normally only talks to a few sites")
        if score >= 2 and self._once(ip, base, "risk"):
            self._alert(ip, "warning" if score >= 3 else "notice", f"{dev} contacted a suspicious site: {base}",
                        f"{name}. Why: {'; '.join(why)}. Fine if someone uses it on purpose; otherwise check the device "
                        "with Investigate and an antivirus scan.")

    # ---------- lookups (in a thread) ----------
    def _refresh_lists(self) -> None:
        """The suffix list (monthly) and Spamhaus DROP (daily), kept in the module's folder."""
        folder = self.ctx.module_dir
        folder.mkdir(parents=True, exist_ok=True)
        for fname, url, max_age, target in self.LISTS:
            f = folder / fname
            fresh = f.exists() and time.time() - f.stat().st_mtime < max_age
            if not fresh:
                try:
                    st, body = http_get(url, timeout=30)
                    if st == 200 and len(body) > 1000:
                        f.write_bytes(body)
                except OSError as e:
                    self.ctx.log.info("Could not download %s: %s", url, e)
            if f.exists() and self._loaded.get(fname) != f.stat().st_mtime:
                target.load(f.read_text(encoding="utf-8", errors="replace"))
                self._loaded[fname] = f.stat().st_mtime

    def _cloudflare(self, base: str) -> int | None:
        st, body = http_get(f"{self.CF_URL}?name={urllib.parse.quote(base)}&type=A",
                            headers={"accept": "application/dns-json"}, timeout=8)
        if st != 200:
            return None
        d = json.loads(body)
        return int(any(a.get("data") == "0.0.0.0" for a in d.get("Answer") or []))

    def _registered(self, base: str) -> tuple[float | None, bool]:
        """(when the domain was registered, whether the registry answered)."""
        url = REGISTRIES.url(base)
        if not url or SUFFIXES.is_hosted(base):
            return None, True  # no registry for the ending, or a platform's name: no age to ask about
        st, body = http_get(url, headers={"accept": "application/rdap+json"}, timeout=10)
        if st == 429 or st >= 500:
            self._rd_pause = time.time() + 600
            return None, False
        if st != 200:
            return None, True  # not in RDAP (some country endings): no age, no sign
        for e in json.loads(body).get("events") or []:
            if e.get("eventAction") == "registration" and e.get("eventDate"):
                try:
                    return self._ts(e["eventDate"]), True
                except ValueError:
                    break
        return None, True

    def _lookups(self) -> list[str]:
        """A few sites per round. Returns the sites that are now fully checked."""
        done, cf, rd, now = [], 0, 0, time.time()
        for base in list(self.todo)[: self.CF_PER_ROUND * 3]:
            r = self.rep.setdefault(base, {"domain": base, "blocked": None, "registered": None, "cf_ts": None, "rd_ts": None})
            r["tries"] = r.get("tries", 0) + 1
            try:
                if (not r["cf_ts"] or now - r["cf_ts"] > self.CF_AGAIN_S) and cf < self.CF_PER_ROUND:
                    cf += 1
                    v = self._cloudflare(self.todo[base][0][1] if self.todo.get(base) else base)  # the full name:
                    # Cloudflare lists some names below a harmless domain, and answers for everything under a listed one
                    if v is not None:
                        r["blocked"], r["cf_ts"] = v, now
                if not r["rd_ts"] and rd < self.RDAP_PER_ROUND and now > self._rd_pause:
                    rd += 1
                    reg, answered = self._registered(base)
                    if answered:
                        r["registered"], r["rd_ts"] = reg, now
            except (OSError, ValueError) as e:
                self.ctx.log.info("Site check of %s failed: %s", base, e)
            if r["cf_ts"] and (r["rd_ts"] or r["blocked"]):
                done.append(base)
            elif r["tries"] >= 6 and now > self._rd_pause:  # a name no service can answer for: judge it on what we know
                r["cf_ts"], r["rd_ts"] = r["cf_ts"] or now, r["rd_ts"] or now
                done.append(base)
        if done:
            self.db.execute("INSERT OR REPLACE INTO dns_rep(domain, blocked, registered, cf_ts, rd_ts) VALUES (?,?,?,?,?)",
                            [(b, self.rep[b]["blocked"], self.rep[b]["registered"], self.rep[b]["cf_ts"], self.rep[b]["rd_ts"])
                             for b in done])
        for _, _, a, _ in self.ip_hits:
            if a not in self.geo:
                try:
                    st, body = http_get(f"http://ip-api.com/json/{a}?fields=country,org,isp", timeout=8)
                    g = json.loads(body) if st == 200 and body else {}
                except (OSError, ValueError):
                    g = {}
                self.geo[a] = " · ".join(x for x in (g.get("country"), g.get("org") or g.get("isp")) if x) or "unknown owner"
        return done

    def _after_lookups(self, done: list[str]) -> None:
        for base in done:
            self.checked += 1
            for ip, name in self.todo.pop(base, []):
                self._judge(ip, name, base, self.rep.get(base))
        hits, self.ip_hits = self.ip_hits, []
        for ip, name, a, net in hits:
            if self._once(ip, a, "drop"):
                _, dev = self._dev(ip)
                self._alert(ip, "warning", f"{dev} contacted a criminal network: {a}",
                            f"{name} points to {a} ({self.geo.get(a, 'unknown owner')}), in a network that Spamhaus lists "
                            f"as run by criminals ({net}). Check the device with Investigate and an antivirus scan.")

    def top(self, hours: float = 24, n: int = 3) -> dict:
        """Most contacted sites (registered domain) per IP, for the column in the device list."""
        since = time.time() - hours * 3600
        out: dict[str, dict] = {}
        for r in self.db.query("SELECT ip, domain, SUM(n) AS n, SUM(blocked) AS b FROM dnsq WHERE hour >= ? GROUP BY ip, domain",
                               (since - since % 3600,)):
            o = out.setdefault(r["ip"], {"sites": {}, "blocked": 0, "total": 0})
            b = base_domain(r["domain"])
            o["sites"][b] = o["sites"].get(b, 0) + r["n"]
            o["blocked"] += r["b"]
            o["total"] += r["n"]
        return {ip: {"top": sorted(o["sites"], key=o["sites"].get, reverse=True)[:n], "blocked": o["blocked"],
                     "total": o["total"], "sites": len(o["sites"])} for ip, o in out.items()}

    def device(self, ip: str | None, hours: float = 24, limit: int = 40) -> dict:
        if not ip:
            return {"enabled": self.enabled, "domains": [], "total": 0, "blocked": 0}
        since = time.time() - hours * 3600
        doms = self.db.query("SELECT domain, SUM(n) AS n, SUM(blocked) AS blocked, MIN(hour) AS first FROM dnsq "
                             "WHERE ip = ? AND hour >= ? GROUP BY domain ORDER BY SUM(n) DESC LIMIT ?",
                             (ip, since - since % 3600, limit))
        tot = self.db.query("SELECT COALESCE(SUM(n),0) AS n, COALESCE(SUM(blocked),0) AS b, COUNT(DISTINCT domain) AS d "
                            "FROM dnsq WHERE ip = ? AND hour >= ?", (ip, since - since % 3600))[0]
        return {"enabled": self.enabled, "domains": doms, "total": tot["n"], "blocked": tot["b"], "distinct": tot["d"]}

    # ---------- your own filter rules ----------
    DOMAIN_RX = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

    @staticmethod
    def make_rule(domain: str, action: str, client: str | None = None) -> str:
        """||x^ blocks x and everything under it. @@ = allow. $client = only for one device."""
        rule = ("@@" if action == "allow" else "") + f"||{domain}^"
        return rule + (f"$client='{client}'" if client else "")

    def rules(self) -> list[str]:
        return [r for r in (self._get("/control/filtering/status").get("user_rules") or []) if r.strip()]

    def add_rule(self, domain: str, action: str, client: str | None = None) -> list[str]:
        domain = domain.strip().lower().rstrip(".")
        if not self.DOMAIN_RX.match(domain) or action not in ("block", "allow"):
            raise ValueError("Invalid domain or action")
        rule = self.make_rule(domain, action, client)
        opposite = self.make_rule(domain, "allow" if action == "block" else "block", client)
        rules = [r for r in self.rules() if r not in (rule, opposite)] + [rule]
        self._get("/control/filtering/set_rules", {"rules": rules})
        return rules

    def remove_rule(self, rule: str) -> list[str]:
        rules = [r for r in self.rules() if r != rule]
        self._get("/control/filtering/set_rules", {"rules": rules})
        return rules

    def protect(self) -> dict[str, str]:
        """The DNS filter's own server: pausing it would break DNS for the whole network."""
        host = urllib.parse.urlparse(self.url).hostname
        return {host: "the DNS filter (AdGuard Home)"} if host else {}

    def status(self) -> dict:
        rows = [{"label": "Site checks", "state": "up" if self.online else "",
                 "value": f"checked: {len(self.rep or {})} sites · waiting: {len(self.todo)}" if self.online
                 else "off: only checks made here, nothing is asked online"}]
        return {"url": self.url, "host": urllib.parse.urlparse(self.url).hostname, "rows": rows}
