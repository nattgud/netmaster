"""TP-Link range extenders with the older web page (RE200 and alike), which tplinkrouterc6u cannot talk to by itself.

They only answer a request that tells which page it comes from, and have their own forms for who is connected and how
well they hear the router. An extender has to use its router's channel, so nothing about the Wi-Fi is changed here."""
from __future__ import annotations

import requests
from tplinkrouterc6u import Connection, TplinkC1200Router
from tplinkrouterc6u.common.dataclass import Device, Status
from tplinkrouterc6u.common.helper import get_ip, get_mac

from netmaster.sdk import Busy

BANDS = {"2g": "24g", "5g": "5g"}       # our name -> the end of its names
CONN = {"2.4GHz": Connection.HOST_2G, "5GHz": Connection.HOST_5G}


class WrongPassword(RuntimeError):
    pass


class Extender(TplinkC1200Router):
    def __init__(self, host: str, password: str, timeout: int = 15):
        super().__init__(host, password, timeout=timeout)
        self.link: dict[str, int] = {}      # band -> 0 (nothing) to 3 (good): how well it hears the router

    def _login(self, data: dict) -> requests.Response:
        return requests.post(f"{self.host}/cgi-bin/luci/;stok=/login?form=login", data=data, headers=self._headers_login, timeout=self.timeout)

    def there(self) -> bool:
        """Is it one of these? Asks without the password."""
        try:
            page = requests.get(f"{self.host}/webpages/pages/userrpm/wifiCoverage.html", timeout=self.timeout)
            if page.status_code != 200 or "form=repeater" not in page.text:
                return False
            self._pwdNN, self._pwdEE = self._login({"operation": "read"}).json()["data"]["password"]
            return True
        except (requests.RequestException, ValueError, KeyError, TypeError):
            return False

    def authorize(self) -> None:
        if not self.there():
            raise ConnectionError("The range extender does not answer")
        r = self._login({"operation": "login", "password": self._encryption.rsa_encrypt(self.password, self._pwdNN, self._pwdEE)})
        try:
            got = r.json()
        except ValueError:
            got = {}
        why = str(got.get("errorcode") or "")
        if "conflict" in why:
            raise Busy("Paused: someone is logged in to the router's web page")
        if why in ("login failed", "exceeded max attempts"):
            raise WrongPassword("The range extender does not accept the password")
        self._stok, self._sysauth = (got.get("data") or {}).get("stok"), r.cookies.get("sysauth")
        if not self._stok or not self._sysauth:
            raise RuntimeError("The range extender did not let NetMaster log in")
        self._logged = True

    def get_status(self) -> Status:
        own = self.request("admin/status?form=repeater", "operation=read") or {}
        up = self.request("admin/status?form=rootAP", "operation=read") or {}
        found = self.request("admin/status?form=device", "operation=read")
        st = Status()
        for band, end in BANDS.items():
            on = own.get(f"repeater_enable_{end}")
            setattr(st, f"wifi_{band}_enable", None if on is None else str(on).lower() in ("on", "1", "true"))
            level = str(up.get(f"ap_signal_{end}", ""))
            if level.isdigit() and own.get(f"repeater_conn_{end}") != "disconnected":
                self.link[band] = int(level)
        st.devices = [Device(CONN.get(str(d.get("type")), Connection.WIRED if "wire" in str(d.get("type")).lower() else Connection.UNKNOWN),
                             get_mac(d["mac"]), get_ip(d.get("ip") or "0.0.0.0"), d.get("name") or "")
                      for d in found or [] if isinstance(d, dict) and d.get("mac")] if isinstance(found, list) else []
        return st
