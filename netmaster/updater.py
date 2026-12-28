"""Updates for NetMaster itself and for its modules (Settings → Updates).

NetMaster itself:
- Windows: checks GitHub for a newer release and updates in place (below).
- Home Assistant app: Home Assistant knows the latest version (Supervisor API, /addons/self/info), but an app may
  not update itself, so the page links to the app's page in Home Assistant, where the user presses Update.
Modules: the marketplace index is read again on every check; installed modules with a newer version are listed
and can be updated one by one or all at once.

The Windows update runs as its own one-time scheduled task (SYSTEM), because it stops NetMaster on the way: it downloads
NetMaster.zip from that release, replaces netmaster/, web/ and scripts/ (data/ and .venv are kept) and runs
scripts/install-service.ps1, which installs new requirements and starts NetMaster again. Open apps reload
themselves when the new version answers.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from . import __version__, host
from .modules import too_old

log = logging.getLogger("netmaster.update")
REPO = "nattgud/netmaster"
CHECK_EVERY_S = 6 * 3600
ROOT = Path(__file__).resolve().parent.parent
UPDATE_TASK = "NetMaster update"
SUPERVISOR = os.environ.get("NETMASTER_SUPERVISOR_URL", "http://supervisor")  # another address only in tests

_SCRIPT = r"""$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$dest = '{root}'
$log = Join-Path $dest 'data\update.log'
Start-Transcript -Path $log -Force | Out-Null
$tmp = Join-Path $env:TEMP "netmaster-update-$([guid]::NewGuid().ToString('N'))"
try {{
    New-Item -ItemType Directory -Force $tmp | Out-Null
    Write-Output 'Downloading NetMaster {version}'
    $zip = Join-Path $tmp 'NetMaster.zip'
    Invoke-WebRequest '{url}' -OutFile $zip -UseBasicParsing
    Expand-Archive $zip (Join-Path $tmp 'x')
    if (-not (Test-Path (Join-Path $tmp 'x\netmaster\__init__.py'))) {{ throw 'The download is not a NetMaster release' }}
    Write-Output 'Stopping NetMaster'
    Stop-ScheduledTask -TaskName 'NetMaster' -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process | Where-Object {{ $_.CommandLine -like '*-m netmaster*' -or $_.CommandLine -like '*tray.pyw*' }} |
        ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }}
    Start-Sleep 2
    Write-Output 'Replacing files'
    foreach ($d in 'netmaster', 'web', 'scripts') {{ Remove-Item -Recurse -Force (Join-Path $dest $d) -ErrorAction SilentlyContinue }}
    Copy-Item (Join-Path $tmp 'x\*') $dest -Recurse -Force
    & (Join-Path $dest 'scripts\install-service.ps1')
    Write-Output 'Done'
}} catch {{
    Write-Output "Update failed: $_"
    Start-ScheduledTask -TaskName 'NetMaster' -ErrorAction SilentlyContinue
}} finally {{
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName '{task}' -Confirm:$false -ErrorAction SilentlyContinue
    Stop-Transcript | Out-Null
}}
"""


def _ver(v) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in str(v).lstrip("v").split("."))


class Updater:
    def __init__(self, events, data_dir: Path, modules=None):
        self.events, self.data_dir, self.modules = events, data_dir, modules
        self.latest: dict | None = None   # {"version", "notes", "url", "published", "zip"}
        self.checked: float | None = None
        self.error: str | None = None
        self.updating: str | None = None  # the version being installed
        self.ha: dict | None = None       # Home Assistant app: {"slug", "auto_update", "latest", "available"}
        self.mod_error: str | None = None
        self.mod_updating: list[str] = []  # modules waiting to be or being updated by "Update all"
        self._mods: tuple[float, list[dict]] = (0.0, [])

    # The version we already told the user about, kept across restarts so each version gives one notification.
    def _told(self) -> str:
        try:
            return (self.data_dir / "update_notified.txt").read_text("utf-8").strip()
        except OSError:
            return ""

    def _set_told(self, version: str) -> None:
        try:
            (self.data_dir / "update_notified.txt").write_text(version, "utf-8")
        except OSError as e:
            log.info("Could not save update_notified.txt: %s", e)

    # ---------- checking ----------
    def _fetch(self) -> dict:
        req = urllib.request.Request(f"https://api.github.com/repos/{REPO}/releases/latest",
                                     headers={"User-Agent": "NetMaster", "Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(req, timeout=15) as r:
            rel = json.loads(r.read(2_000_000))
        version = str(rel.get("tag_name") or "").lstrip("v")
        if not version:
            raise ValueError("The release has no version")
        zip_url = next((a.get("browser_download_url") for a in rel.get("assets") or []
                        if a.get("name") == "NetMaster.zip"), None)
        return {"version": version, "notes": (rel.get("body") or "")[:4000], "url": rel.get("html_url"),
                "published": rel.get("published_at"), "zip": zip_url}

    def _ha_info(self) -> dict:
        """The app's own info from Home Assistant. Every app may read it; no extra permissions needed."""
        req = urllib.request.Request(f"{SUPERVISOR}/addons/self/info",
                                     headers={"Authorization": f"Bearer {os.environ.get('SUPERVISOR_TOKEN', '')}"})
        with urllib.request.urlopen(req, timeout=15) as r:
            d = json.loads(r.read(2_000_000)).get("data") or {}
        return {"slug": d.get("slug"), "auto_update": bool(d.get("auto_update")),
                "latest": str(d.get("version_latest") or "") or None, "available": bool(d.get("update_available"))}

    async def check(self) -> dict:
        errors = []
        if host.HOME_ASSISTANT:
            try:
                self.ha = await asyncio.to_thread(self._ha_info)
            except Exception as e:
                errors.append(f"Home Assistant did not answer: {e}")
        try:
            self.latest = await asyncio.to_thread(self._fetch)  # the release notes (and on Windows the download)
        except Exception as e:
            if not host.HOME_ASSISTANT or not self.ha:
                errors.append(f"Could not check for updates: {e}")
        self.error = " · ".join(errors) or None
        if self.error:
            log.info("%s", self.error)
        self.checked = time.time()
        if self.available and self._told() != self.latest_version:
            self._set_told(self.latest_version)
            self.events.emit("system", "notice", f"NetMaster {self.latest_version} is available",
                             f"You have {__version__}. "
                             + ("Update it in Home Assistant: Settings → Updates in NetMaster has a link."
                                if host.HOME_ASSISTANT else "Update under Settings → Updates."),
                             "netmaster", kind="netmaster_update")
        await self.check_modules()
        return self.status()

    async def run(self) -> None:
        await asyncio.sleep(30)  # let everything else start first
        while True:
            await self.check()
            await asyncio.sleep(CHECK_EVERY_S)

    @property
    def latest_version(self) -> str | None:
        if host.HOME_ASSISTANT:
            return (self.ha or {}).get("latest") or None
        return (self.latest or {}).get("version")

    @property
    def available(self) -> bool:
        if host.HOME_ASSISTANT:  # only what Home Assistant can install, not a release it has not seen yet
            return bool(self.ha and self.ha.get("available"))
        return bool(self.latest) and _ver(self.latest["version"]) > _ver(__version__)

    # ---------- modules ----------
    def module_updates(self, fresh: bool = False) -> list[dict]:
        """Installed modules with a newer version in the marketplace, from the index last read (never waits for the
        network: the status is sent often). check_modules() reads the index again."""
        if not self.modules:
            return []
        if fresh or time.time() - self._mods[0] > 60:
            inst = self.modules.installed()
            out = [{"id": m["id"], "name": m["name"], "installed": inst[m["id"]]["version"], "available": m["version"]}
                   for m in (self.modules._remote or (0, []))[1] if m["id"] in inst and _ver(m["version"]) > _ver(inst[m["id"]]["version"])
                   and not too_old(m)]
            self._mods = (time.time(), sorted(out, key=lambda x: x["name"].lower()))
        return self._mods[1]

    async def check_modules(self) -> None:
        if not self.modules:
            return
        try:
            await asyncio.to_thread(self.modules._index, True)
            self.mod_error = self.modules.source_error
            ups = await asyncio.to_thread(self.module_updates, True)
        except Exception as e:
            self.mod_error = f"Could not check the modules: {e}"[:200]
            return
        key = ",".join(f"{m['id']}={m['available']}" for m in ups)
        try:
            told = (self.data_dir / "module_updates_notified.txt").read_text("utf-8").strip()
        except OSError:
            told = ""
        if ups and key != told:
            new = [m for m in ups if f"{m['id']}={m['available']}" not in told.split(",")]
            if new:
                self.events.emit("system", "notice", "Module updates are available",
                                 ", ".join(f"{m['name']} {m['available']}" for m in new) + ". Update under Settings → Updates.",
                                 "netmaster", kind="module_update")
        try:
            (self.data_dir / "module_updates_notified.txt").write_text(key, "utf-8")
        except OSError:
            pass

    def update_modules(self, ids: list[str] | None = None) -> list[str]:
        """Updates the given modules (all with an update when None) one at a time, in the background."""
        ups = {m["id"] for m in self.module_updates(True)}
        todo = [m for m in (ids if ids is not None else sorted(ups)) if m in ups and m not in self.mod_updating]
        if not todo:
            raise ValueError("No module updates to install")
        first = not self.mod_updating
        self.mod_updating += todo
        if first:
            asyncio.get_running_loop().create_task(self._update_modules())
        return todo

    async def _update_modules(self) -> None:
        try:
            while self.mod_updating:
                mid = self.mod_updating[0]
                self.modules.start_install(mid)
                while self.modules.jobs.get(mid, {}).get("running"):
                    await asyncio.sleep(0.5)
                self.mod_updating.pop(0)
                self._mods = (0.0, [])
        finally:
            self.mod_updating = []
            self._mods = (0.0, [])

    @staticmethod
    def can_update() -> tuple[bool, str | None]:
        """Only a Windows install run by the NetMaster scheduled task can update itself."""
        if host.HOME_ASSISTANT:
            return False, "Home Assistant does not let an app update itself: press Update on NetMaster's page in Home Assistant."
        if sys.platform != "win32":
            return False, "Automatic updates only work on Windows. Download the new version from GitHub."
        if not (ROOT / "scripts" / "install-service.ps1").exists():
            return False, "This copy has no install scripts. Update it the way you installed it."
        if (ROOT / ".git").exists():
            return False, "This is a git checkout (development copy). Update it with git."
        return True, None

    def status(self) -> dict:
        ok, why = self.can_update()
        jobs = self.modules.jobs if self.modules else {}
        return {"current": __version__, "latest": self.latest_version, "available": self.available,
                "notes": (self.latest or {}).get("notes"), "url": (self.latest or {}).get("url"),
                "published": (self.latest or {}).get("published"), "checked": self.checked, "error": self.error,
                "can_update": ok, "why_not": why, "updating": self.updating, "managed": host.HOME_ASSISTANT,
                "ha": self.ha, "modules": self.module_updates(), "modules_error": self.mod_error,
                "modules_updating": list(self.mod_updating),
                "module_jobs": {k: v for k, v in jobs.items() if v.get("running") or v.get("error")}}

    # ---------- updating ----------
    def start(self) -> None:
        ok, why = self.can_update()
        if not ok:
            raise ValueError(why)
        if not self.available:
            raise ValueError("You already have the latest version")
        if not self.latest.get("zip"):
            raise ValueError("The release has no NetMaster.zip")
        version = self.latest["version"]
        script = self.data_dir / "update.ps1"
        script.write_text(_SCRIPT.format(root=str(ROOT).replace("'", "''"), url=self.latest["zip"].replace("'", "''"),
                                         version=version, task=UPDATE_TASK), "utf-8-sig")
        ps = ("$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "
              f"'-NoProfile -ExecutionPolicy Bypass -File \"{script}\"'; "
              "$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest; "
              "$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 1) -AllowStartIfOnBatteries; "
              f"Register-ScheduledTask -TaskName '{UPDATE_TASK}' -Action $a -Principal $p -Settings $s -Force | Out-Null; "
              f"Start-ScheduledTask -TaskName '{UPDATE_TASK}'")
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps], capture_output=True,
                           text=True, timeout=60, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if r.returncode:
            raise RuntimeError(f"Could not start the update: {(r.stderr or r.stdout).strip()[-300:]}")
        self.updating = version
        self.events.emit("system", "info", f"Updating NetMaster to {version}",
                         "NetMaster restarts in a minute or two. Open pages reload by themselves.", "netmaster")
        log.info("Update to %s started", version)
