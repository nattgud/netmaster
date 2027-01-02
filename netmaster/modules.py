"""The module marketplace: installs, configures and runs modules (see sdk.py for how to write one).

Modules come from the module source: a folder with index.json and one sub-folder per module,
normally the modules/ folder of the NetMaster repository on GitHub. Nothing is installed by
default; the user picks modules in the app. Installed modules live in data/modules/<id>. Settings are in data/modules.json, passwords in
data/secrets.json (never sent back to the browser).
"""
from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import json
import logging
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__, host
from .config import DATA_DIR, load_settings
from .sdk import Busy, Context, ModuleBase

log = logging.getLogger("netmaster.modules")

INSTALLED = DATA_DIR / "modules"
STATE_FILE = DATA_DIR / "modules.json"
SECRETS_FILE = DATA_DIR / "secrets.json"
# In the Home Assistant app the program itself is replaced by every update, so what modules need is kept with the data.
PACKAGES = DATA_DIR / "python" / f"{sys.version_info[0]}.{sys.version_info[1]}" if host.HOME_ASSISTANT else None
ID_RX = re.compile(r"^[a-z0-9_]{1,40}$")
DEVICE_RX = re.compile(r"^[a-z0-9]{1,8}$")
FILE_RX = re.compile(r"^[A-Za-z0-9_\-]+(\.[A-Za-z0-9]+)?$")
TYPES = ("text", "password", "number", "bool", "select")
LANG_RX = re.compile(r"^[a-z]{2}$")
METRICS_SCHEMA = """
CREATE TABLE IF NOT EXISTS module_metrics(
    module TEXT NOT NULL,
    key TEXT NOT NULL,
    ts REAL NOT NULL,
    value REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS module_metrics_idx ON module_metrics(module, key, ts);
"""
METRICS_KEEP_S = 30 * 86400
METRIC_EVERY_S = 60        # at most one stored value per metric and minute


if PACKAGES and str(PACKAGES) not in sys.path:
    sys.path.append(str(PACKAGES))  # last, so NetMaster's own packages always win


def _read_json(path: Path, default):
    try:
        return json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return default


def _write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), "utf-8")
    tmp.replace(path)


def _fetch(url: str, limit: int = 2_000_000) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "NetMaster"})
    with urllib.request.urlopen(req, timeout=20) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError("File too large")
    return data


def _ver(v) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in str(v).split("."))


def too_old(meta: dict) -> str | None:
    """The NetMaster version the module asks for ("netmaster" in module.json) when this one is older, else None."""
    need = str(meta.get("netmaster") or "")
    return need if need and _ver(need) > _ver(__version__) else None


def validate_meta(meta: dict) -> dict:
    """Checks a module.json and fills in defaults."""
    if not isinstance(meta, dict) or not ID_RX.match(str(meta.get("id", ""))):
        raise ValueError("module.json needs an id (lowercase letters, digits, _)")
    meta.setdefault("name", meta["id"])
    meta.setdefault("version", "0")
    meta.setdefault("description", "")
    meta.setdefault("provides", [])
    meta.setdefault("requires", [])
    meta.setdefault("files", ["module.py"])
    meta.setdefault("settings", [])
    meta.setdefault("actions", [])
    # the module's own view in the page: a web.js (and web.css) that draws its sections (NetMaster 0.2.25+)
    meta.setdefault("web", [])
    if not isinstance(meta["web"], list) or any(f not in meta["files"] or not str(f).endswith((".js", ".css")) for f in meta["web"]):
        raise ValueError("\"web\" in module.json lists .js and .css files that are also under \"files\"")
    for f in meta["files"]:
        if not FILE_RX.match(str(f)):
            raise ValueError(f"Invalid file name in module.json: {f}")
    for s in meta["settings"]:
        if not s.get("key") or s.get("type", "text") not in TYPES:
            raise ValueError(f"Invalid setting in module.json: {s}")
        if s.get("type") == "select":
            # a list of choices: ["a", "b"] or [{"value": "a", "label": "Shown"}]
            opts = [o if isinstance(o, dict) else {"value": o, "label": str(o)} for o in s.get("options") or []]
            if not opts or any("value" not in o for o in opts):
                raise ValueError(f"A select setting needs options: {s['key']}")
            s["options"] = [{"value": str(o["value"]), "label": str(o.get("label", o["value"]))} for o in opts]
    for a in meta["actions"]:
        if not isinstance(a, dict) or not ID_RX.match(str(a.get("id", ""))) or not a.get("label"):
            raise ValueError(f"Invalid action in module.json: {a}")
    try:
        re.compile(str(meta.get("recognizes") or "")[:300])
    except re.error as e:
        raise ValueError(f"Invalid \"recognizes\" in module.json: {e}") from None
    if (dev := meta.get("devices")) is not None:
        # the module runs once per device (router, server ...) that the user adds (NetMaster 0.4.0+)
        keys = {s["key"] for s in meta["settings"]}
        if not isinstance(dev, dict) or not dev.get("add") or dev.get("by") and dev["by"] not in keys:
            raise ValueError("\"devices\" in module.json needs \"add\" (the button's text), and \"by\" is one of the settings")
        for mv in dev.get("moved") or []:
            if not DEVICE_RX.match(str(mv.get("id", ""))) or not isinstance(mv.get("settings"), dict) or not set(mv["settings"]) <= keys:
                raise ValueError(f"Invalid \"moved\" in module.json: {mv}")
    meta.setdefault("notifications", [])
    for n in meta["notifications"]:
        if not isinstance(n, dict) or not ID_RX.match(str(n.get("id", ""))) or not n.get("label") or not n.get("match"):
            raise ValueError(f"Invalid notification type in module.json: {n}")
        try:
            re.compile(str(n["match"]))
        except re.error as e:
            raise ValueError(f"Invalid match pattern in notification type {n['id']}: {e}") from None
        if len(str(n["match"])) > 500:
            raise ValueError(f"The match pattern of notification type {n['id']} is too long")
    return meta


FIRST = "1"     # the device a module had before it could have several; it keeps the plain names for its files and keys


def _key(mid: str, device: str = FIRST) -> str:
    """Where one device of a module is kept: in instances, tasks, the settings and the secrets."""
    return mid if device == FIRST else f"{mid}@{device}"


def _same(v) -> str:
    return re.sub(r"^https?://", "", str(v or "").strip().lower()).rstrip("/")


class ModuleManager:
    def __init__(self, cfg, db, events, syslog, inventory, net, local_ip=lambda: None):
        self.cfg, self.db, self.events, self.syslog, self.inventory, self.net = cfg, db, events, syslog, inventory, net
        self.local_ip = local_ip
        self.usage = self.wifi = None       # insights.Usage / WifiWatch, set by app
        self.pause_fn = None                # async (mac, paused, via) -> bool, set by app
        self.protected_fn = lambda: {}      # {mac: reason} for devices that must never be paused, set by app
        self.l2 = self.geo = None           # packet access and traceroute, set by app
        self.status_fn = lambda: {}         # the same status the web page gets, set by app
        self.instances: dict[str, ModuleBase] = {}
        self.born: dict[str, int] = {}          # when each of them started (ms)
        self.tasks: dict[str, asyncio.Task] = {}
        self.load_errors: dict[str, str] = {}
        self.traffic: dict[str, dict] = {}
        self.traffic_ts: float | None = None
        self._ap_read: dict[str, float] = {}    # access point's IP → when it last told who uses it
        self._remote: tuple[float, list] | None = None
        self.source_error: str | None = None
        self.jobs: dict[str, dict] = {}
        self._clients: dict[str, tuple[dict, float]] = {}   # router module -> (traffic by MAC, when)
        self._metric_last: dict[tuple[str, str], float] = {}
        self._metric_meta: dict[str, dict] = {}            # module -> {key: {"label", "unit"}}
        with db._lock, db._conn:
            db._conn.executescript(METRICS_SCHEMA)
        self._migrate_legacy()

    # ---------- stored state ----------
    def _state(self) -> dict:
        return _read_json(STATE_FILE, {})

    def _secrets(self) -> dict:
        return _read_json(SECRETS_FILE, {})

    def web_file(self, mid: str, name: str):
        """A file of the module's own view (listed under "web" in its module.json), or None."""
        meta = self.installed().get(mid)
        if not meta or name not in meta["web"]:
            return None
        path = INSTALLED / mid / name
        return path if path.is_file() else None

    def installed(self) -> dict[str, dict]:
        out = {}
        if INSTALLED.is_dir():
            for d in sorted(INSTALLED.iterdir()):
                if d.name.startswith(".") or not d.is_dir():
                    continue  # a half-finished install
                try:
                    out[d.name] = validate_meta(json.loads((d / "module.json").read_text("utf-8")))
                except (OSError, ValueError) as e:
                    self.load_errors[d.name] = f"Broken module.json: {e}"
        return out

    # ---------- the devices of a module ----------
    def device_ids(self, mid: str, meta: dict | None = None) -> list[str]:
        """The devices the user has added, in order. A module without "devices" in its module.json has just one."""
        meta = meta or self.installed().get(mid) or {}
        return list(self._state().get(mid, {}).get("devices") or [FIRST]) if meta.get("devices") else [FIRST]

    def of(self, mid: str) -> list[ModuleBase]:
        """The running instances of a module, one per device."""
        return [m for m in self.instances.values() if m.ctx.id == mid]

    def _host(self, mid: str, device: str, meta: dict, settings: dict | None = None) -> str:
        """The address of a device, from its settings."""
        by = (meta.get("devices") or {}).get("by")
        v = str((self.settings_for(mid, meta, device) if settings is None else settings).get(by) or "").strip() if by else ""
        if not v:
            return (self.net.gateway.host if meta.get("devices", {}).get("gateway") and self.net and self.net.gateway else "") or ""
        return (urlsplit(v).hostname or v) if "://" in v else v

    def _own_name(self, host: str) -> str:
        """What the user calls the device with that address."""
        return self.cfg.routers.get(host) or next((d["name"] for d in self.inventory.devices.values() if d.get("ip") == host and d.get("name")), "")

    def _places(self, mid: str, meta: dict) -> dict[str, str]:
        """{device: where it is}, never two alike: the address, with the port or a number when they share the address."""
        by = (meta.get("devices") or {}).get("by")
        ids = self.device_ids(mid, meta)
        out = {d: self._host(mid, d, meta) for d in ids}
        for d in [d for d in ids if out[d] and list(out.values()).count(out[d]) > 1]:
            try:
                port = urlsplit(str(self.settings_for(mid, meta, d).get(by) or "")).port
            except ValueError:
                port = None
            out[d] += f":{port}" if port else ""
        taken = list(out.values())
        return {d: f"{p} #{taken[:i + 1].count(p)}" if p and taken.count(p) > 1 else p for i, (d, p) in enumerate(out.items())}

    def device_names(self, mid: str, status: dict[str, dict] | None = None) -> dict[str, str]:
        """{device: name}: the user's own name for it, else what it says it is, else its address. Never two alike."""
        meta = self.installed().get(mid) or {}
        names, places = {}, self._places(mid, meta)
        for d, place in places.items():
            inst, host = self.instances.get(_key(mid, d)), self._host(mid, d, meta)
            said = ""
            if inst:
                try:
                    said = (status[d] if status and d in status else inst.status()).get("name") or ""
                except Exception:
                    pass
            names[d] = (host and self._own_name(host)) or (said if said not in (meta.get("name"), host) else "") or place or meta.get("name", mid)
        return {d: f"{n} ({places[d]})" if places[d] and places[d] != n and list(names.values()).count(n) > 1 else n for d, n in names.items()}

    def _move_old_settings(self, mid: str, meta: dict) -> None:
        """A module that used to have settings for one more device ("ap_host" ...) gets that device in its list instead."""
        state, secrets = self._state(), self._secrets()
        changed = False
        for mv in (meta.get("devices") or {}).get("moved") or []:
            old, oldsec = state.get(mid, {}).get("settings", {}), secrets.get(mid, {})
            by = mv["settings"].get(meta["devices"].get("by"))
            if not by or not str(old.get(by) or "").strip():
                continue
            kinds = {s["key"]: s.get("type", "text") for s in meta["settings"]}
            new = {k: v for k, v in old.items() if k in kinds and k not in mv["settings"]}
            newsec = {}
            for k, was in mv["settings"].items():
                src, dst = (oldsec, newsec) if kinds[k] == "password" else (old, new)
                if was in src:
                    dst[k] = src.pop(was)
            key = _key(mid, mv["id"])
            state[key], secrets[key] = {"settings": new}, newsec
            ids = state[mid].setdefault("devices", [FIRST])
            if mv["id"] not in ids:
                ids.append(mv["id"])
            changed = True
        if changed:
            _write_json(SECRETS_FILE, secrets)
            _write_json(STATE_FILE, state)

    def add_device(self, mid: str, settings: dict) -> str:
        """One more router, server ... for a module. Returns its id."""
        meta = self.installed().get(mid)
        if not meta or not meta.get("devices"):
            raise ValueError("This module can only have one")
        by = meta["devices"].get("by")
        if by and str(settings.get(by) or "").strip():
            # a module that was just installed has an empty place waiting: fill that one first
            empty = next((d for d in self.device_ids(mid, meta) if not self._host(mid, d, meta)), None)
            if empty:
                self.configure(mid, settings, True, empty)
                return empty
        state = self._state()
        entry = state.setdefault(mid, {"enabled": False, "settings": {}})
        n = max([int(entry.get("last_device") or 1), *(int(d) for d in entry.get("devices") or [] if d.isdigit())]) + 1
        self._save_settings(mid, meta, settings, device := str(n), new=True)
        self.start(mid)
        return device

    def remove_device(self, mid: str, device: str) -> None:
        meta = self.installed().get(mid)
        ids = self.device_ids(mid, meta) if meta else []
        if device not in ids:
            raise ValueError("It is not in the list")
        if len(ids) < 2:
            raise ValueError("Turn the module off or uninstall it instead")
        self.stop(mid)
        state, secrets, key = self._state(), self._secrets(), _key(mid, device)
        state[mid]["devices"] = [d for d in ids if d != device]
        if device == FIRST:
            state[mid]["settings"] = {}
        else:
            state.pop(key, None)
        secrets.pop(key, None)
        _write_json(STATE_FILE, state)
        _write_json(SECRETS_FILE, secrets)
        if device != FIRST and DEVICE_RX.match(device):
            shutil.rmtree(DATA_DIR / "module-data" / key, ignore_errors=True)
            metrics = {k: v for k, v in self.metric_keys(mid).items() if not k.endswith(f"@{device}")}
            self._metric_meta[mid] = metrics
            self.db.set_meta(f"metrics_{mid}", json.dumps(metrics))
            with self.db._lock, self.db._conn:
                self.db._conn.execute("DELETE FROM module_metrics WHERE module = ? AND substr(key, ?) = ?",
                                      (mid, -len(device) - 1, f"@{device}"))
        self.start(mid)

    def settings_for(self, mid: str, meta: dict, device: str = FIRST) -> dict:
        stored = self._state().get(_key(mid, device), {}).get("settings", {})
        secrets = self._secrets().get(_key(mid, device), {})
        out = {}
        for s in meta["settings"]:
            v = secrets.get(s["key"]) if s.get("type") == "password" else stored.get(s["key"])
            out[s["key"]] = s.get("default", "" if s.get("type") != "bool" else False) if v is None else v
        return out

    # ---------- running ----------
    def _load_class(self, mid: str):
        path = INSTALLED / mid / "module.py"
        # forget the module and its own helper files (netmaster_module_<id>_*) from an earlier load, so an
        # update while NetMaster runs never mixes new and old files
        for name in [n for n in sys.modules if n == f"netmaster_module_{mid}" or n.startswith(f"netmaster_module_{mid}_")]:
            del sys.modules[name]
        spec = importlib.util.spec_from_file_location(f"netmaster_module_{mid}", path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
        cls = getattr(mod, "Module", None)
        if not (isinstance(cls, type) and issubclass(cls, ModuleBase)):
            raise TypeError("module.py has no class Module(ModuleBase)")
        return cls

    @staticmethod
    def _missing(requires: list[str]) -> bool:
        """Whether a package that a module needs is not installed (after a restore, or a new Python version)."""
        from importlib.metadata import PackageNotFoundError, distribution
        for r in requires:
            try:
                distribution(re.split(r"[\[<>=!~; ]", r, maxsplit=1)[0])
            except PackageNotFoundError:
                return True
            except ValueError:
                pass
        return False

    def start(self, mid: str, device: str | None = None) -> None:
        """Starts a module, once per device. With "device" only that one is started again."""
        meta = self.installed().get(mid)
        running = self.of(mid) if device else []
        self.stop(mid, device)
        if not meta:
            return
        self._move_old_settings(mid, meta)
        if not self._state().get(mid, {}).get("enabled"):
            return
        ids = self.device_ids(mid, meta)
        places = self._places(mid, meta) if len(ids) > 1 else {}
        try:
            cls = type(running[0]) if running else self._load_class(mid)    # the devices of a module share its code
        except Exception as e:
            log.exception("Module %s could not be loaded", mid)
            self.load_errors[mid] = f"{type(e).__name__}: {e}"[:300]
            return
        for d in [d for d in ids if device in (None, d)]:
            key = _key(mid, d)
            try:
                data_dir = DATA_DIR / "module-data" / key
                data_dir.mkdir(parents=True, exist_ok=True)
                settings = self.settings_for(mid, meta, d)
                inst = cls(Context(self, mid, data_dir, d, places.get(d)), settings, meta)
            except Exception as e:
                log.exception("Module %s could not be loaded", key)
                self.load_errors[key] = f"{type(e).__name__}: {e}"[:300]
                continue
            self.load_errors.pop(key, None)
            self.instances[key] = inst
            self.born[key] = time.time_ns() // 1_000_000
            self.tasks[key] = asyncio.create_task(self._guard(key, inst))

    async def _guard(self, mid: str, inst: ModuleBase) -> None:
        """Runs a module and restarts it after a crash, so one bad module never takes NetMaster down."""
        while True:
            try:
                await inst.run()
                return
            except asyncio.CancelledError:
                raise
            except Busy as e:
                inst.last_error = str(e) or "Busy: someone is logged in to the device's web page"
                await asyncio.sleep(300)
            except Exception as e:
                log.exception("Module %s crashed", mid)
                inst.error(e)
                await asyncio.sleep(60)

    def stop(self, mid: str, device: str | None = None) -> None:
        for key in [k for k in {*self.tasks, *self.instances, *self.load_errors}
                    if k.partition("@")[0] == mid and device in (None, k.partition("@")[2] or FIRST)]:
            if t := self.tasks.pop(key, None):
                t.cancel()
            if "@" in key:
                self.load_errors.pop(key, None)
            if inst := self.instances.pop(key, None):
                try:
                    inst.ctx._close()
                    inst.stop()
                except Exception:
                    log.exception("Module %s failed to stop", key)
                if self._clients.pop(key, None) is not None:
                    self._merge_clients()

    def start_all(self) -> None:
        self.refresh_types()
        for mid, meta in self.installed().items():
            if host.HOME_ASSISTANT and self._missing(meta.get("requires") or []):
                self.tasks[mid] = asyncio.create_task(self._start_with_packages(mid, meta))
            else:
                self.start(mid)

    async def _start_with_packages(self, mid: str, meta: dict) -> None:
        self.load_errors[mid] = "Installing what the module needs…"
        while True:
            try:
                await asyncio.to_thread(self._pip, meta["requires"], lambda pct, step: None)
                break
            except Exception as e:  # probably no internet yet
                self.load_errors[mid] = str(e)[:300]
                await asyncio.sleep(120)
        self.load_errors.pop(mid, None)
        self.tasks.pop(mid, None)  # this task: start() must not cancel it
        self.start(mid)

    # ---------- what modules add to the rest of the app ----------
    def refresh_types(self) -> None:
        """Notification types the installed modules declare (module.json "notifications")."""
        from .push import set_module_types
        types = []
        for mid, meta in self.installed().items():
            for n in meta.get("notifications") or []:
                types.append({"id": f"{mid}.{n['id']}", "group": n.get("group") or meta["name"], "label": n["label"],
                              "desc": n.get("desc", ""), "match": n["match"], "default": bool(n.get("default", True))})
        set_module_types(types)

    def strings(self) -> str:
        """The installed modules' translations (strings.tsv in each module folder), as one TSV in the same
        column order as web/i18n/strings.tsv. A module's file may have any subset of the languages."""
        main = (Path(__file__).resolve().parent.parent / "web" / "i18n" / "strings.tsv")
        try:
            langs = main.read_text("utf-8").split("\n", 1)[0].strip().split("\t")
        except OSError:
            langs = ["en"]
        out = ["\t".join(langs)]
        for mid in self.installed():
            f = INSTALLED / mid / "strings.tsv"
            try:
                rows = f.read_text("utf-8-sig").splitlines()
            except OSError:
                continue
            head = [h.strip() for h in rows[0].split("\t")] if rows else []
            if not head or head[0] != "en" or not all(LANG_RX.match(h) for h in head):
                log.warning("Module %s: strings.tsv must start with a header row such as en<TAB>sv", mid)
                continue
            for r in rows[1:]:
                c = r.split("\t")
                if c and c[0].strip():
                    by = {h: (c[i] if i < len(c) else "") for i, h in enumerate(head)}
                    out.append("\t".join(by.get(lang, "").replace("\r", "") for lang in langs))
        return "\n".join(out) + "\n"

    def device_info(self, mac: str) -> list[dict]:
        """What modules know about one device (switch port, access point, containers ...)."""
        d = self.inventory.devices.get(mac) or {}
        out = []
        for m in self.instances.values():
            mid = m.ctx.id
            if type(m).device_info is ModuleBase.device_info and type(m).device_actions is ModuleBase.device_actions:
                continue
            try:
                rows = m.device_info(mac, d.get("ip"))
                acts = [a | {"device": m.ctx.device} for a in m.device_actions(mac, d.get("ip")) or [] if isinstance(a, dict) and a.get("id") and a.get("label")][:8]
            except Exception as e:
                log.debug("Module %s device_info failed: %s", mid, e)
                continue
            rows = [{"label": str(r.get("label", "")), "value": str(r.get("value", "")),
                     "state": r.get("state") if r.get("state") in ("up", "degraded", "down") else ""}
                    for r in rows or [] if isinstance(r, dict)][:20]
            if rows or acts:
                out.append({"module": mid, "name": m.meta["name"], "rows": rows, "actions": acts})
        return out

    def device_cells(self) -> dict:
        """The values for the columns modules add to the device list: {"module.column": {mac: value}}."""
        out: dict[str, dict] = {}
        for m in self.instances.values():
            mid = m.ctx.id
            cols = self._device_columns(mid, m)
            if not cols:
                continue
            try:
                for mac, row in (m.device_cells() or {}).items():
                    for c in cols:
                        if (v := row.get(c["id"].split(".", 1)[1])) is not None:
                            out.setdefault(c["id"], {}).setdefault(str(mac).lower(), v)
            except Exception as e:
                log.debug("Module %s device_cells failed: %s", mid, e)
        return out

    @staticmethod
    def _device_columns(mid: str, m: ModuleBase) -> list[dict]:
        try:
            return [{**c, "id": f"{mid}.{c['id']}"} for c in m.device_columns() or []][:10]
        except Exception as e:
            log.debug("Module %s device_columns failed: %s", mid, e)
            return []

    @staticmethod
    def _attention(m: ModuleBase) -> list[dict]:
        try:
            return [a for a in m.attention() or [] if isinstance(a, dict) and a.get("label")][:10]
        except Exception as e:
            log.debug("attention failed: %s", e)
            return []

    # ---------- metrics (ctx.record) ----------
    def record(self, mid: str, key: str, value: float, label: str = "", unit: str = "") -> None:
        meta = self._metric_meta.setdefault(mid, {})
        if key not in meta or meta[key] != {"label": label or key, "unit": unit}:
            meta[key] = {"label": label or key, "unit": unit}
            self.db.set_meta(f"metrics_{mid}", json.dumps(meta))
        now = time.time()
        if now - self._metric_last.get((mid, key), 0) < METRIC_EVERY_S:
            return
        self._metric_last[(mid, key)] = now
        self.db.execute("INSERT INTO module_metrics(module, key, ts, value) VALUES (?,?,?,?)", [(mid, key, now, float(value))])

    def metric_keys(self, mid: str) -> dict:
        if mid not in self._metric_meta:
            try:
                self._metric_meta[mid] = json.loads(self.db.get_meta(f"metrics_{mid}") or "{}")
            except ValueError:
                self._metric_meta[mid] = {}
        return self._metric_meta[mid]

    def metrics(self, mid: str, hours: float = 24, points: int = 144) -> dict:
        """{key: {"label", "unit", "points": [[ts, average], ...]}} for the module's graphs."""
        hours = min(max(hours, 1), METRICS_KEEP_S / 3600)
        since = time.time() - hours * 3600
        step = max(60.0, hours * 3600 / points)
        out, names = {}, self.device_names(mid)
        for key, m in self.metric_keys(mid).items():
            if len(names) > 1 and (who := names.get(key.partition("@")[2] or FIRST)):
                m = {**m, "device": who}
            rows = self.db.query("SELECT CAST((ts - ?) / ? AS INTEGER) AS b, AVG(value) AS v, MAX(ts) AS ts "
                                 "FROM module_metrics WHERE module = ? AND key = ? AND ts >= ? GROUP BY b ORDER BY b",
                                 (since, step, mid, key, since))
            out[key] = {**m, "points": [[r["ts"], round(r["v"], 3)] for r in rows]}
        return out

    def prune_metrics(self) -> None:
        with self.db._lock, self.db._conn:
            self.db._conn.execute("DELETE FROM module_metrics WHERE ts < ?", (time.time() - METRICS_KEEP_S,))
            known = set(self.installed())
            for (mod,) in self.db._conn.execute("SELECT DISTINCT module FROM module_metrics").fetchall():
                if mod not in known:
                    self.db._conn.execute("DELETE FROM module_metrics WHERE module = ?", (mod,))

    def stop_all(self) -> None:
        for mid in {k.partition("@")[0] for k in [*self.instances, *self.tasks]}:
            self.stop(mid)

    # ---------- capabilities ----------
    def providers(self, what: str) -> list[ModuleBase]:
        """Every running module that provides this. Several router modules may run at once
        (for example a firewall and a Wi-Fi controller); the one that can pause devices comes first."""
        found = [m for m in self.instances.values() if what in m.meta.get("provides", [])]
        if what == "router":
            gw = self.net.gateway.host if self.net and self.net.gateway else None
            found.sort(key=lambda m: (not hasattr(m, "block"), not gw or getattr(m, "host", None) != gw))
        return found

    def provider(self, what: str) -> ModuleBase | None:
        return next(iter(self.providers(what)), None)

    def collect(self, name: str) -> list[dict]:
        """One list, filled by every module that has something for it."""
        out = []
        for m in self.instances.values():
            mid = m.ctx.id
            try:
                out += [{**i, "module": mid} for i in (m.contribute() or {}).get(name) or [] if isinstance(i, dict)]
            except Exception as e:
                log.debug("Module %s contribute failed: %s", mid, e)
        return out

    @property
    def public_ip(self) -> str | None:
        return next((ip for r in self.providers("router") if (ip := getattr(r, "public_ip", None))), None)

    CLIENTS_MAX_AGE_S = 600   # a router module that stopped reporting no longer counts

    def report_clients(self, key: str, clients: list[dict]) -> None:
        traffic = {}
        for c in clients:
            ip, mac = c.get("ip"), str(c.get("mac") or "").lower().replace("-", ":")
            if not mac:
                continue
            if ip:
                self.inventory.observe_dhcp(str(ip), mac, c.get("hostname"))
            elif mac not in self.inventory.devices:
                continue        # an access point that only knows the MAC address adds to known devices
            traffic[mac] = {k: c.get(k) for k in ("down", "up", "usage", "signal", "online_s", "ssid", "conn", "ap", "ap_ip", "ap_conn")}
        self._clients[key] = (traffic, time.time())
        self._merge_clients()
        for sink in (self.usage, self.wifi):
            if sink:
                sink.record(self.traffic)

    def report_access_point(self, ip: str) -> None:
        """This router or access point has just told which devices use its Wi-Fi."""
        self._ap_read[str(ip)] = time.time()

    def access_points_read(self) -> list[str]:
        return [ip for ip, ts in self._ap_read.items() if time.time() - ts < self.CLIENTS_MAX_AGE_S]

    def _merge_clients(self) -> None:
        """One view of all clients. When several routers know a device, the first one with a value wins
        per field (the main router for traffic, the Wi-Fi controller fills in signal and network name)."""
        order = [m.ctx.key for m in self.providers("router")]
        now, merged, newest = time.time(), {}, None
        for mid in order + [m for m in self._clients if m not in order]:
            if mid not in self._clients:
                continue
            traffic, ts = self._clients[mid]
            if now - ts > self.CLIENTS_MAX_AGE_S:
                continue
            newest = max(newest or 0, ts)
            for mac, row in traffic.items():
                have = merged.setdefault(mac, {})
                for k, v in row.items():
                    if have.get(k) is None and v is not None:
                        have[k] = v
        self.traffic, self.traffic_ts = merged, newest

    def blocked(self) -> set[str]:
        """Paused MACs, from every router module that can pause."""
        out: set[str] = set()
        for r in self.providers("router"):
            out |= {str(x).lower() for x in getattr(r, "blocked", None) or []}
        return out

    def pauser(self, mac: str) -> ModuleBase | None:
        """The router module to pause/resume a device with: the one that has it paused, else the first that can."""
        can = [r for r in self.providers("router") if hasattr(r, "block")]
        return next((r for r in can if mac in {str(x).lower() for x in getattr(r, "blocked", None) or []}),
                    can[0] if can else None)

    def load_mbps(self) -> float:
        return sum((t.get("down") or 0) + (t.get("up") or 0) for t in self.traffic.values()) * 8 / 1e6

    def router_status(self) -> dict:
        routers = self.providers("router")
        if not routers:
            return {"enabled": False, "traffic": self.traffic, "ap_read": self.access_points_read(), "blocked": [], "audit": None}
        r = routers[0]
        st = r.status()
        names = {m.ctx.id: self.device_names(m.ctx.id) for m in routers}
        audit = getattr(r, "audit", None)
        for x in routers[1:]:       # what the other routers' own check found, each with the router's name
            audit = (audit or []) + [{**c, "id": f"{c.get('id')}@{x.ctx.key}", "where": names[x.ctx.id].get(x.ctx.device, x.meta["name"])}
                                     for c in getattr(x, "audit", None) or []] or audit
        return {**st, "enabled": True, "module": r.meta["id"], "name": st.get("name") or r.meta["name"],
                "last_ok": r.last_ok, "last_error": r.last_error, "clients": len(self.traffic),
                "traffic": self.traffic, "ap_read": self.access_points_read(), "blocked": sorted(self.blocked()),
                "audit": audit, "audit_ts": getattr(r, "audit_ts", None),
                "public_ip": self.public_ip, "can_block": any(hasattr(x, "block") for x in routers),
                "others": [{"module": x.meta["id"], "name": names[x.ctx.id].get(x.ctx.device) if x.ctx.many else x.meta["name"], "last_ok": x.last_ok,
                            "last_error": x.last_error} for x in routers[1:]]}

    def dns_status(self) -> dict:
        d = self.provider("dns")
        if not d:
            return {"enabled": False}
        return {**d.status(), "enabled": True, "module": d.meta["id"], "name": d.meta["name"],
                "last_ok": d.last_ok, "last_error": d.last_error, "can_edit_rules": hasattr(d, "add_rule")}

    def protected(self) -> dict[str, str]:
        """IP = reason, for devices modules say must never be paused (e.g. the DNS filter's server)."""
        out = {}
        for m in self.instances.values():
            if hasattr(m, "protect"):
                try:
                    out.update(m.protect())
                except Exception:
                    pass
        return out

    def services(self) -> list[dict]:
        """Service checks done by modules, shown together with the built-in ones."""
        out = []
        for m in self.instances.values():
            mid = m.ctx.id
            try:
                st = m.status()
                if svc := st.get("service"):
                    out.append({**svc, "module": mid})
                out.extend({**s, "module": mid} for s in st.get("services") or [] if isinstance(s, dict))  # several at once (NetMaster 0.2.6+)
            except Exception:
                pass
        return out

    def status(self) -> list[dict]:
        state, out = self._state(), []
        for mid, meta in self.installed().items():
            ids, insts, said = self.device_ids(mid, meta), {m.ctx.device: m for m in self.of(mid)}, {}
            for d, m in insts.items():
                try:
                    said[d] = m.status() or {}
                except Exception as e:
                    said[d] = {"error": str(e)}
            inst = next((insts[d] for d in ids if d in insts), None)
            extra = said[inst.ctx.device] if inst else {}
            rows = {d: [r for r in s.get("rows") or [] if isinstance(r, dict)][:50] for d, s in said.items()}
            names = self.device_names(mid, said) if meta.get("devices") else {}
            many, all_ = len(ids) > 1, [insts[d] for d in ids if d in insts]
            attention = [a | ({"value": " · ".join(x for x in (names[m.ctx.device], a.get("value")) if x), "panel": self._panel_id(a.get("panel") or "main", m)} if many else {})
                         for m in all_ for a in self._attention(m)]
            errors = [e for d in ids if (e := (insts[d].last_error if d in insts else None) or self.load_errors.get(_key(mid, d)))]
            drawn = [m for m in all_ if type(m).panel is not ModuleBase.panel]
            out.append({"id": mid, "name": meta["name"], "version": meta["version"], "provides": meta["provides"], "web": meta["web"],
                        "enabled": bool(state.get(mid, {}).get("enabled")), "running": any(k.partition("@")[0] == mid for k in self.tasks),
                        "last_ok": max((m.last_ok for m in all_ if m.last_ok), default=None),
                        "last_error": errors[0] if errors else None,
                        # one line per router, server ... for modules that can have several
                        "devices": [{"id": d, "name": names[d], "host": said.get(d, {}).get("host") or self._host(mid, d, meta, insts[d].settings if d in insts else None),
                                     "last_ok": insts[d].last_ok if d in insts else None,
                                     "last_error": (insts[d].last_error if d in insts else None) or self.load_errors.get(_key(mid, d)),
                                     "rows": rows.get(d, [])} for d in ids] if meta.get("devices") else None,
                        "host": extra.get("host"), "label": extra.get("name"), "recognizes": meta.get("recognizes") or "",
                        "columns": self._device_columns(mid, inst) if inst else [],         # in the device list
                        "attention": attention,                 # what to do, on the Overview
                        # a short list shown in the module's card: [{"label", "value", "state": up|degraded|down}]
                        "rows": [r for d in ids for r in rows.get(d, [])][:50],
                        "charts": list(self.metric_keys(mid)),
                        # a panel on the Overview: the page fetches GET /api/modules/{id}/panel when this changes
                        "panel": self._panel_rev(drawn)})
        return out

    # ---------- panels ----------
    def _panel_rev(self, insts: list[ModuleBase]) -> str | None:
        """Changes whenever one of the module's devices has something new to draw. A module counts from the start
        again when it is updated or restarted, so when it started is part of it."""
        revs = [getattr(m, "panel_rev", 0) for m in insts]
        return "-".join(f"{m.ctx.device}.{self.born.get(m.ctx.key, 0)}.{r}" for m, r in zip(insts, revs)) if any(revs) else None

    @staticmethod
    def _panel_id(pid: str, m: ModuleBase) -> str:
        return pid if m.ctx.device == FIRST else f"{pid}@{m.ctx.device}"

    def panel(self, mid: str) -> dict:
        """What a module draws. With several devices every one draws its own, and its buttons lead back to it.
        Passed on as the module wrote it: what it means is up to NetMaster's views and the module's own (web.js)."""
        insts = self.of(mid)
        if not insts:
            raise LookupError("The module is not running")
        out, notes, names = [], set(), self.device_names(mid) if len(insts) > 1 else {}
        for m in insts:
            p = m.panel() or {}
            ps = [q for q in (p["panels"] if isinstance(p.get("panels"), list) else [p] if p else []) if isinstance(q, dict)]
            if not m.ctx.many:
                out += ps
                continue
            ours = {q.get("id") or "main" for q in ps}
            for q in ps:
                q = self._for_device(q, m, ours) | {"id": self._panel_id(q.get("id") or "main", m)}
                if not q.get("list"):
                    q["subtitle"] = " · ".join(x for x in (names.get(m.ctx.device), q.get("subtitle")) if x)
                elif q.get("note"):         # one list together: say it once
                    if (q["list"], q["note"]) in notes:
                        q.pop("note")
                    else:
                        notes.add((q["list"], q["note"]))
                if q.get("sections"):
                    q["sections"] = [s | {"id": self._panel_id(s["id"], m)} if s.get("id") else s for s in q["sections"]]
                out.append(q)
        return {"panels": out, "rev": self._panel_rev(insts) or 0}

    def _for_device(self, x, m: ModuleBase, ours: set):
        """A copy where every button says which device it is for, and links between the device's own panels still fit."""
        if isinstance(x, list):
            return [self._for_device(v, m, ours) for v in x]
        if not isinstance(x, dict):
            return x
        out = {k: self._panel_id(v, m) if k == "panel" and v in ours else self._for_device(v, m, ours) if isinstance(v, (dict, list)) else v
               for k, v in x.items()}
        if "label" in x and x.get("id") in {a["id"] for a in m.meta.get("actions", [])}:
            out["device"] = m.ctx.device
        return out

    # ---------- marketplace / install ----------
    def _source_get(self, rel: str, limit: int = 2_000_000) -> bytes:
        """A file from the module source: an https:// URL or a local folder (handy when writing modules)."""
        src = (self.cfg.module_source or "").strip().rstrip("/")
        if src.startswith("https://") or src.startswith("http://localhost") or src.startswith("http://127.0.0.1"):
            return _fetch(f"{src}/{rel}", limit)
        if src.startswith("http://"):
            raise ValueError("The module source must use https://")
        path = Path(src).expanduser().resolve() / rel
        if not path.is_file():
            raise FileNotFoundError(rel)
        data = path.read_bytes()
        if len(data) > limit:
            raise ValueError("File too large")
        return data

    def _index(self, force: bool = False) -> list[dict]:
        if self._remote and not force and time.time() - self._remote[0] < 600:
            return self._remote[1]
        items, self.source_error = [], None
        try:
            idx = json.loads(self._source_get("index.json"))
            for m in idx.get("modules", []):
                try:
                    items.append(validate_meta(dict(m)))
                except ValueError:
                    pass
        except Exception as e:
            self.source_error = f"The marketplace is not reachable: {e}"[:200]
            log.info("%s", self.source_error)
        self._remote = (time.time(), items)
        return items

    def catalog(self, refresh: bool = False) -> list[dict]:
        """Every module in the marketplace, plus the ones that are installed."""
        found = {m["id"]: m for m in self._index(refresh)}
        state, inst = self._state(), self.installed()
        for mid, meta in inst.items():
            found.setdefault(mid, meta)
        out = []
        for mid, m in sorted(found.items(), key=lambda kv: kv[1]["name"].lower()):
            meta = inst.get(mid, m)
            many = bool(mid in inst and meta.get("devices"))
            ids, names = (self.device_ids(mid, meta), self.device_names(mid)) if many else ([FIRST], {})
            acts = []
            for a in meta.get("actions", []) if mid in inst else []:
                for d in ids if not a.get("panel_only") else ids[:1]:
                    acts.append(a | {"options": self._options(_key(mid, d), a["id"])} | ({"device": d, "device_name": names[d]} if len(ids) > 1 else {}))
            out.append({
                "id": mid, "name": m["name"], "description": m["description"],
                "description_i18n": m.get("description_i18n") or {}, "author": m.get("author", ""),
                "available_version": m["version"] if mid in {x["id"] for x in self._index()} else None,
                "installed_version": inst[mid]["version"] if mid in inst else None,
                "update": mid in inst and _ver(m["version"]) > _ver(inst[mid]["version"]) and not too_old(m),
                "needs_netmaster": too_old(m),
                "provides": m["provides"], "requires": m["requires"],
                "enabled": bool(state.get(mid, {}).get("enabled")),
                # for a module that can have several: one set of settings per device, and an empty one for the next
                "settings": self._form(mid, meta, None if many or mid not in inst else FIRST),
                "devices": [{"id": d, "name": names[d], "settings": self._form(mid, meta, d)} for d in ids] if many else None,
                "add_label": meta["devices"]["add"] if many else None, "device_by": (meta.get("devices") or {}).get("by"),
                "recognizes": meta.get("recognizes") or "",
                "actions": acts,
            })
        return out

    def _form(self, mid: str, meta: dict, device: str | None) -> list[dict]:
        """The settings with their values, as the page shows them. Passwords are never sent, only whether one is saved."""
        values = self.settings_for(mid, meta, device) if device else {}
        secrets = self._secrets().get(_key(mid, device), {}) if device else {}
        return [s | {"value": "" if s.get("type") == "password" else values.get(s["key"], s.get("default")),
                     "is_set": bool(secrets.get(s["key"])) if s.get("type") == "password" else None} for s in meta["settings"]]

    def _options(self, key: str, aid: str) -> list[dict] | None:
        inst = self.instances.get(key)
        try:
            return inst.action_options(aid) if inst else None
        except Exception as e:
            log.warning("Module %s action options: %s", key, e)
            return None

    async def run_action(self, mid: str, aid: str, value: str | None, device: str | None = None) -> str:
        """Runs a module's button, for the device it belongs to (else the first). The module must be running."""
        inst = self.instances.get(_key(mid, device)) if device else next(iter(self.of(mid)), None)
        if not inst:
            raise ValueError("Turn the module on first")
        act = next((a for a in inst.meta.get("actions", []) if a["id"] == aid), None)
        if not act:
            raise ValueError("Unknown action")
        # a button that takes the network down for someone waits until nothing else is measuring or restarting
        if act.get("disrupts") and (why := self.events.planned.busy()):
            raise ValueError(why)
        return str(await inst.action(aid, value) or "Done")

    def install(self, mid: str, progress=lambda pct, step: None) -> dict:
        """Downloads a module from the marketplace and installs its requirements. Blocking: run in a thread.
        progress(percent, text) is called along the way."""
        if not ID_RX.match(mid):
            raise ValueError("Invalid module id")
        progress(2, "Looking up the module")
        entry = next((m for m in self._index(force=True) if m["id"] == mid), None)
        if not entry:
            raise ValueError("The module is not in the marketplace" + (f" ({self.source_error})" if self.source_error else ""))
        if need := too_old(entry):
            raise ValueError(f"Update NetMaster to {need} first")
        tmp = INSTALLED / f".{mid}.tmp"
        shutil.rmtree(tmp, ignore_errors=True)
        tmp.mkdir(parents=True)
        try:
            progress(5, "Downloading")
            meta = validate_meta(json.loads(self._source_get(f"{mid}/module.json")))
            if meta["id"] != mid:
                raise ValueError("module.json id does not match")
            (tmp / "module.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), "utf-8")
            hashes = entry.get("sha256") or {}
            for i, f in enumerate(meta["files"]):
                data = self._source_get(f"{mid}/{f}")
                if f in hashes and hashlib.sha256(data).hexdigest() != hashes[f]:
                    raise ValueError(f"Checksum mismatch for {f}")
                (tmp / f).write_bytes(data)
                progress(5 + 25 * (i + 1) / len(meta["files"]), f"Downloaded {f}")
            if meta["requires"]:
                self._pip(meta["requires"], progress)
            progress(97, "Finishing")
            dest = INSTALLED / mid
            # Windows can hold new files for a moment (virus scan, indexing): try the move a few times.
            for attempt in range(10):
                try:
                    shutil.rmtree(dest, ignore_errors=True)
                    tmp.replace(dest)
                    break
                except PermissionError:
                    if attempt == 9:
                        raise
                    time.sleep(0.5)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        progress(100, "Installed")
        self.refresh_types()
        log.info("Installed module %s %s", mid, meta["version"])
        return meta

    @staticmethod
    def _pip(requires: list[str], progress) -> None:
        """pip install, with a rough progress estimate from its output (30% -> 95%)."""
        progress(30, "Installing requirements: " + ", ".join(requires))
        where = []
        if PACKAGES:
            PACKAGES.mkdir(parents=True, exist_ok=True)
            where = ["--target", str(PACKAGES), "--upgrade", "--no-cache-dir", "--root-user-action", "ignore"]
        p = subprocess.Popen([sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--progress-bar", "off",
                              *where, *requires], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        pct, tail = 30.0, []
        for line in p.stdout:
            line = line.strip()
            tail = (tail + [line])[-8:]
            if line.startswith(("Collecting", "Downloading", "Requirement already satisfied", "Installing", "Building", "Successfully")):
                pct += (95 - pct) * 0.2
                progress(pct, line[:120])
        if p.wait(timeout=900) != 0:
            raise RuntimeError("Could not install requirements: " + " | ".join(tail)[-400:])
        importlib.invalidate_caches()

    def start_install(self, mid: str) -> None:
        """Runs install() in the background; follow it in self.jobs[mid]."""
        if self.jobs.get(mid, {}).get("running"):
            return
        job = self.jobs[mid] = {"running": True, "pct": 0, "step": "Starting", "error": None}

        def progress(pct, step):
            job["pct"], job["step"] = round(pct), step

        async def go():
            try:
                while self.events.planned.working():    # an update restarts the module, maybe in the middle of a change
                    job["step"] = "Waiting for the network check"
                    await asyncio.sleep(1)
                await asyncio.to_thread(self.install, mid, progress)
                if mid in self.instances or self._state().get(mid, {}).get("enabled"):
                    self.start(mid)  # an update: restart with the new code
            except Exception as e:
                job["error"] = str(e)[:400]
            finally:
                job["running"] = False
        asyncio.create_task(go())

    def uninstall(self, mid: str) -> None:
        self.stop(mid)
        if ID_RX.match(mid):
            shutil.rmtree(INSTALLED / mid, ignore_errors=True)
        state, secrets = self._state(), self._secrets()
        for d in (state, secrets):
            for k in [k for k in d if k.partition("@")[0] == mid]:
                del d[k]
        _write_json(STATE_FILE, state)
        _write_json(SECRETS_FILE, secrets)
        self.refresh_types()
        self._metric_meta.pop(mid, None)
        self.db.set_meta(f"metrics_{mid}", "{}")
        with self.db._lock, self.db._conn:
            self.db._conn.execute("DELETE FROM module_metrics WHERE module = ?", (mid,))

    def configure(self, mid: str, settings: dict | None = None, enabled: bool | None = None, device: str = FIRST) -> None:
        meta = self.installed().get(mid)
        if not meta:
            raise ValueError("Module is not installed")
        if device not in self.device_ids(mid, meta):
            raise ValueError("It is not in the list")
        was = bool(self._state().get(mid, {}).get("enabled"))
        self._save_settings(mid, meta, settings, device, enabled)
        # the other devices keep running when only this one was changed
        self.start(mid, device if was and enabled is not False and self.of(mid) else None)

    def _save_settings(self, mid: str, meta: dict, settings: dict | None, device: str, enabled: bool | None = None, new: bool = False) -> None:
        state, secrets, key = self._state(), self._secrets(), _key(mid, device)
        main = state.setdefault(mid, {"enabled": False, "settings": {}})
        entry = state.setdefault(key, {"settings": {}})
        if new:
            main["devices"], main["last_device"] = [*self.device_ids(mid, meta), device], int(device)
            main["enabled"] = True
        for s in meta["settings"]:
            if settings is None or s["key"] not in settings:
                continue
            v, t = settings[s["key"]], s.get("type", "text")
            if t == "password":
                if v:  # empty = keep the stored password
                    secrets.setdefault(key, {})[s["key"]] = str(v)
                continue
            try:
                v = bool(v) if t == "bool" else float(v) if t == "number" else str(v).strip()
            except (TypeError, ValueError):
                raise ValueError(f"Invalid value for {s.get('label', s['key'])}") from None
            if t == "select" and v not in {o["value"] for o in s["options"]}:
                raise ValueError(f"Invalid value for {s.get('label', s['key'])}")
            entry["settings"][s["key"]] = v
        devices = meta.get("devices") or {}
        if (by := devices.get("by")) and settings is not None:
            if new and not str(settings.get(by) or "").strip():
                raise ValueError("Write its address")

            def address(d: str, values: dict) -> str:
                return _same(values.get(by) or self._host(mid, d, meta, values))
            mine = address(device, entry["settings"])
            # the same router twice would fight over the login
            if devices.get("unique") and mine and any(address(d, self.settings_for(mid, meta, d)) == mine
                                                      for d in self.device_ids(mid, meta) if d != device):
                raise ValueError("That address is already in the list")
        if enabled is not None:
            main["enabled"] = bool(enabled)
        _write_json(STATE_FILE, state)
        _write_json(SECRETS_FILE, secrets)

    # ---------- older versions ----------
    def _migrate_legacy(self) -> None:
        """Older versions had the TP-Link, NETGEAR and AdGuard support built in, with passwords in
        data/*_password.txt. Turn those into installed, configured modules (once)."""
        if STATE_FILE.exists():
            return
        legacy = load_settings().get("_legacy", {})

        def secret(name: str) -> str:
            p = DATA_DIR / name
            return p.read_text("utf-8-sig").strip() if p.is_file() else ""
        plan = []
        if pw := secret("router_password.txt"):
            ra = legacy.get("router_api", {})
            plan.append(("tplink_router", {"host": ra.get("host") or "", "username": ra.get("username") or "admin",
                                           "interval_s": ra.get("interval_s") or 10}, {"password": pw}))
        if pw := secret("netgear_password.txt"):
            plan.append(("netgear_log", {"host": self.cfg.uplink or "", "username": "admin"}, {"password": pw}))
        url = legacy.get("adguard", {}).get("url")
        if not url and (ha := self.cfg.services.get("Home Assistant")):  # older versions guessed the add-on's address
            from urllib.parse import urlparse
            url = f"https://{urlparse(ha).hostname}:3000"
        if (pw := secret("adguard_password.txt")) and url:
            plan.append(("adguard", {"url": url, "username": secret("adguard_user.txt"), "verify_tls": False},
                         {"password": pw}))
        # Services that now have their own module
        from urllib.parse import urlparse
        moved = []
        for name, mid, key in (("Home Assistant", "home_assistant", "token"), ("Jellyfin", "jellyfin", "api_key")):
            if url := self.cfg.services.get(name):
                u = urlparse(url)
                plan.append((mid, {"url": f"{u.scheme}://{u.netloc}"}, {}))
                moved.append(name)
        state, secrets = {}, {}
        for mid, settings, secs in plan:
            try:
                self.install(mid)
            except Exception as e:
                # Try again at the next start (e.g. the marketplace was not reachable).
                log.warning("Could not migrate %s, will retry at next start: %s", mid, e)
                return
            state[mid] = {"enabled": True, "settings": settings}
            secrets[mid] = secs
        if moved:  # the modules check these now; don't alert twice
            from .config import save_settings
            save_settings({"services": {k: v for k, v in self.cfg.services.items() if k not in moved}})
            self.cfg.services = {k: v for k, v in self.cfg.services.items() if k not in moved}
        _write_json(SECRETS_FILE, secrets)
        _write_json(STATE_FILE, state)
        if plan:
            log.info("Migrated built-in integrations to modules: %s", ", ".join(state))
