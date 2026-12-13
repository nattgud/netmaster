"""Moves everything to another computer: one zip with the database, settings, passwords, push key and modules.

The backup is made and restored from Settings → Move or back up. It holds the saved passwords of routers and services
as plain text (they have to work on the new computer), so both need the NetMaster password.
A restore is only unpacked and checked while NetMaster runs; the files are swapped in at the next start.
"""
from __future__ import annotations

import json
import logging
import re
import shutil
import sqlite3
import time
import zipfile
from pathlib import Path

from . import __version__, host
from .config import DATA_DIR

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


def create(db, dest: Path) -> None:
    """Blocking. Writes the backup to dest."""
    snap = dest.with_suffix(".db")
    try:
        db.snapshot(snap)
        con = sqlite3.connect(snap)
        with con:
            con.execute("DELETE FROM sessions")  # logins belong to this installation
        con.execute("PRAGMA journal_mode=DELETE")
        con.close()
        with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED, compresslevel=5) as z:
            z.writestr("backup.json", json.dumps({"app": "netmaster", "version": __version__, "platform": _platform(),
                                                  "created": time.time()}))
            z.write(snap, DB)
            for name in FILES[1:]:
                if (DATA_DIR / name).is_file():
                    z.write(DATA_DIR / name, name)
            for tree in TREES:
                for p in sorted((DATA_DIR / tree).rglob("*")):
                    if p.is_file() and not p.is_symlink() and "__pycache__" not in p.parts:
                        z.write(p, p.relative_to(DATA_DIR).as_posix())
    finally:
        snap.unlink(missing_ok=True)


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


def discard() -> None:
    shutil.rmtree(STAGED, ignore_errors=True)


def apply_pending() -> None:
    """At startup, before the database is opened: swaps in a restore that was checked earlier."""
    INCOMING.unlink(missing_ok=True)
    if not (STAGED / "ready").is_file():
        discard()
        return
    log.info("Restoring a backup")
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
