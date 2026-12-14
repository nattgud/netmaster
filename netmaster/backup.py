"""Moves everything to another computer: one zip with the database, settings, passwords, push key and modules.

The backup is made and restored from Settings → Server and backup. It holds the saved passwords of routers and services
as plain text (they have to work on the new computer), so both need the NetMaster password.
A restore is only unpacked and checked while NetMaster runs; the files are swapped in at the next start.
"""
from __future__ import annotations

import json
import logging
import re
import secrets
import shutil
import sqlite3
import threading
import time
import zipfile
from pathlib import Path

from . import __version__, host
from .config import DATA_DIR
from .db import HISTORY, copy_tables

log = logging.getLogger("netmaster.backup")

DB = "netmaster.db"
FILES = (DB, "settings.json", "modules.json", "secrets.json", "vapid_private.pem")
TREES = ("modules", "module-data")
INCOMING = DATA_DIR / "restore.zip"      # being uploaded
STAGED = DATA_DIR / "restore"            # checked and waiting for the restart
MAX_UNPACKED = 4 * 1024 ** 3
PART_RX = re.compile(r"^(?!\.+$)[^\\/:*?\"<>|\x00-\x1f]{1,150}$")
# Settings that belong to the computer, not to the home. Dropped when the backup moves to another kind of install.
MACHINE_KEYS = ("http_host", "http_port", "https_cert", "https_key", "uplink", "syslog_host", "save_delay_min",
                "speedtest_interval_min")


def _platform() -> str:
    return "homeassistant" if host.HOME_ASSISTANT else "windows" if host.IS_WIN else "linux"


class Job:
    """Making or checking a backup can take minutes, so it runs in its own thread and the page asks how far it is.
    The id is secret: only the page that gave the password knows it, and it is needed to fetch the file."""

    KEEP_S = 1800

    def __init__(self, work):
        self.id = secrets.token_urlsafe(24)
        self.step, self.part, self.error = "copy", 0.0, None
        self.path: Path | None = None
        self.name = f"NetMaster-{time.strftime('%Y-%m-%d')}.zip"
        self._work = work

    def progress(self, step: str, part: float = 0.0) -> None:
        self.step, self.part = step, part

    def run(self) -> None:
        try:
            self._work(self)
            self.progress("ready", 1.0)
        except ValueError as e:
            self.error = str(e)
        except Exception as e:
            log.exception("The backup failed")
            self.error = f"{type(e).__name__}: {e}"
        if self.error:
            self.clean()
        elif self.path:
            t = threading.Timer(self.KEEP_S, self.clean)  # it holds passwords, so it does not stay around
            t.daemon = True
            t.start()

    @property
    def running(self) -> bool:
        return self.step != "ready" and not self.error

    def clean(self) -> None:
        if self.path:
            try:
                self.path.unlink(missing_ok=True)
            except OSError:
                pass  # being downloaded right now; removed at the next start

    def state(self) -> dict:
        return {"step": self.step, "percent": int(self.part * 100), "error": self.error}


_job: Job | None = None


def start(work) -> Job:
    """Runs work(job) in the background. One at a time; raises ValueError if one is already running."""
    global _job
    if _job and _job.running:
        raise ValueError("A backup is already being made")
    if _job:
        _job.clean()
    _job = Job(work)
    threading.Thread(target=_job.run, name="backup", daemon=True).start()
    return _job


def get(job_id: str) -> Job | None:
    return _job if _job and secrets.compare_digest(_job.id.encode(), job_id.encode()) else None


def create(db, job: Job, history: bool = True) -> None:
    """Blocking. Writes the backup to a file in the data folder and puts it in job.path."""
    if history and shutil.disk_usage(DATA_DIR).free < db.path.stat().st_size * 1.6:
        raise ValueError("There is not enough free disk space")
    job.path = dest = DATA_DIR / f"backup-{secrets.token_hex(6)}.zip"
    snap = dest.with_suffix(".db")
    try:
        if history:
            db.snapshot(snap, lambda part: job.progress("copy", part))
        else:
            job.name = job.name.replace("NetMaster-", "NetMaster-settings-")
            db.snapshot_without_history(snap)
        con = sqlite3.connect(snap)
        con.execute("PRAGMA synchronous=OFF")
        con.execute("PRAGMA journal_mode=DELETE")
        with con:
            con.execute("DELETE FROM sessions")  # logins belong to this installation
        con.close()
        job.progress("pack")
        with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as z:
            z.writestr("backup.json", json.dumps({"app": "netmaster", "version": __version__, "platform": _platform(), "history": history,
                                                  "created": time.time()}))
            size, done = max(1, snap.stat().st_size), 0
            with snap.open("rb") as a, z.open(zipfile.ZipInfo.from_file(snap, DB), "w", force_zip64=True) as b:
                while chunk := a.read(1 << 20):
                    b.write(chunk)
                    done += len(chunk)
                    job.progress("pack", done / size)
            for name in FILES[1:]:
                if (DATA_DIR / name).is_file():
                    z.write(DATA_DIR / name, name)
            for tree in TREES:
                for p in sorted((DATA_DIR / tree).rglob("*")):
                    if p.is_file() and not p.is_symlink() and "__pycache__" not in p.parts:
                        z.write(p, p.relative_to(DATA_DIR).as_posix())
    finally:
        for suffix in ("", "-wal", "-shm", "-journal"):
            Path(f"{snap}{suffix}").unlink(missing_ok=True)


def stage(src: Path) -> dict:
    """Blocking. Checks an uploaded backup and unpacks it next to the data. Raises ValueError with a readable reason."""
    discard()
    try:
        with zipfile.ZipFile(src) as z:
            infos = [i for i in z.infolist() if not i.is_dir()]
            names = {i.filename for i in infos}
            if "backup.json" not in names or DB not in names:
                raise ValueError("This is not a NetMaster backup")
            if sum(i.file_size for i in infos) > MAX_UNPACKED:
                raise ValueError("The backup is too large")
            free = shutil.disk_usage(DATA_DIR).free
            if sum(i.file_size for i in infos) * 1.2 > free:
                raise ValueError("There is not enough free disk space")
            meta = json.loads(z.read("backup.json"))
            if meta.get("app") != "netmaster":
                raise ValueError("This is not a NetMaster backup")
            for i in infos:
                parts = i.filename.split("/")
                if not (i.filename in FILES or (len(parts) > 1 and parts[0] in TREES and all(PART_RX.match(p) for p in parts))):
                    continue  # unknown files are left out, never written
                out = STAGED.joinpath(*parts)
                out.parent.mkdir(parents=True, exist_ok=True)
                with z.open(i) as a, out.open("wb") as b:
                    shutil.copyfileobj(a, b, 1 << 20)
        con = sqlite3.connect(STAGED / DB)
        try:
            ok = con.execute("PRAGMA quick_check").fetchone()[0] == "ok"
            con.execute("SELECT COUNT(*) FROM devices").fetchone()
        finally:
            con.close()
        if not ok:
            raise ValueError("The database in the backup is damaged")
        if meta.get("platform") != _platform():
            _drop_machine_settings(STAGED / "settings.json")
            con = sqlite3.connect(STAGED / DB)
            with con:  # phones signed up at the old address; left in, they would get every alert twice
                con.execute("DELETE FROM push_subs")
            con.close()
        (STAGED / "ready").write_text(json.dumps(meta), "utf-8")  # last: without this file nothing is restored
    except (zipfile.BadZipFile, sqlite3.DatabaseError, json.JSONDecodeError, OSError, KeyError) as e:
        discard()
        raise ValueError(f"The backup could not be read: {e}") from e
    except ValueError:
        discard()
        raise
    finally:
        src.unlink(missing_ok=True)
    return meta


def _drop_machine_settings(path: Path) -> None:
    if not path.is_file():
        return
    data = json.loads(path.read_text("utf-8"))
    for k in MACHINE_KEYS:
        data.pop(k, None)
    if not str(data.get("module_source") or "http").startswith("http"):
        data.pop("module_source")  # a folder on the old computer
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), "utf-8")


def _keep_history() -> None:
    """The backup has no history, so this NetMaster keeps its own and only gets the other tables.
    One transaction: after a power cut it is simply done again."""
    new, cur = sqlite3.connect(STAGED / DB), sqlite3.connect(DATA_DIR / DB, isolation_level=None)
    try:
        cur.execute("BEGIN IMMEDIATE")
        copy_tables(new, cur, only_if=lambda table: table not in HISTORY)
        cur.execute("COMMIT")
    finally:
        new.close()
        cur.close()
    (STAGED / DB).unlink()


def discard() -> None:
    shutil.rmtree(STAGED, ignore_errors=True)


def apply_pending() -> None:
    """At startup, before the database is opened: swaps in a restore that was checked earlier."""
    INCOMING.unlink(missing_ok=True)
    for p in DATA_DIR.glob("backup-*"):  # unfinished or not picked up
        if p.suffix in (".zip", ".db") or p.name.endswith(("-wal", "-shm", "-journal")):
            p.unlink(missing_ok=True)
    if not (STAGED / "ready").is_file():
        discard()
        return
    log.info("Restoring a backup")
    meta = json.loads((STAGED / "ready").read_text("utf-8"))
    if not meta.get("history", True) and (STAGED / DB).is_file() and (DATA_DIR / DB).is_file():
        _keep_history()
    if (STAGED / DB).is_file():
        for suffix in ("-wal", "-shm"):
            (DATA_DIR / (DB + suffix)).unlink(missing_ok=True)
    # Safe to repeat after a power cut: what has already moved is simply no longer in the staging folder.
    # Anything the backup does not have keeps its current version.
    for name in (*TREES, *FILES):
        src, dst = STAGED / name, DATA_DIR / name
        if src.is_dir():
            shutil.rmtree(dst, ignore_errors=True)
            src.replace(dst)
        elif src.is_file():
            src.replace(dst)
    discard()
