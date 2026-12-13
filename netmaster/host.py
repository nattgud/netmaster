"""Where NetMaster runs. The Home Assistant app sets NETMASTER_PLATFORM=homeassistant in its image."""
from __future__ import annotations

import json
import os
import sys

IS_WIN = os.name == "nt"
HOME_ASSISTANT = os.environ.get("NETMASTER_PLATFORM") == "homeassistant"

# Home Assistant shows the app in its own page through this proxy, which has already checked the login.
# Nobody on the home network can use the address: it only exists inside the Home Assistant computer.
INGRESS_IP = os.environ.get("NETMASTER_INGRESS_IP", "172.30.32.2") if HOME_ASSISTANT else None
APP_PORT = 9180        # ingress_port in homeassistant/netmaster/config.yaml
APP_PORT_HTTPS = 9181  # only when the user turns on SSL in the app's options


def app_options() -> dict:
    """The options from the app's page in Home Assistant."""
    if not HOME_ASSISTANT:
        return {}
    try:
        with open(os.environ.get("NETMASTER_OPTIONS", "/data/options.json"), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def ssl_files() -> tuple[str, str] | None:
    """Certificate and key that the user picked in the app's options, if SSL is on and both exist."""
    o = app_options()
    if not o.get("ssl"):
        return None
    cert, key = (os.path.join("/ssl", str(o.get(k) or d)) for k, d in (("certfile", "fullchain.pem"), ("keyfile", "privkey.pem")))
    return (cert, key) if os.path.isfile(cert) and os.path.isfile(key) else None


def restart_process() -> None:
    """Ends NetMaster so that it starts again. Save the database first: nothing after this line runs."""
    if IS_WIN:
        os._exit(3)  # the scheduled task's supervisor script starts it again
    os.execv(sys.executable, [sys.executable, "-m", "netmaster"])
