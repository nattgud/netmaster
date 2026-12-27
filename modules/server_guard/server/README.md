# Vakt: the server half of Server guard

A small program that watches a Linux server on the internet and tells NetMaster when something happens. It only alerts. It never blocks, closes or opens anything. NetMaster fetches the alerts over https, so nothing at home is opened, and the server only gets the SHA-256 of NetMaster's key.

## Install

You need systemd, Python 3.9 or newer, and a site with https on the server.

1. Install **Server guard** in NetMaster and copy the fingerprint on its card.
2. On the server:

   ```sh
   curl -fsSLO https://raw.githubusercontent.com/nattgud/netmaster/main/modules/server_guard/server/install.sh
   sudo bash install.sh FINGERPRINT
   ```

3. Do the two steps the installer prints: the `/vakt/` part in the web server, and the address in NetMaster.

Run the installer again to update. `sudo bash install.sh --remove` removes it.

## What it watches

- SSH logins from a new address or with a new key
- keys, users, sudo rules, scheduled jobs, services, firewall and SSH settings
- new ports open to the outside
- new containers with wide access or an unknown image (when Docker is installed)
- Dockge and Hestia logins, and calls to a docker-socket-proxy (when they are installed)
- that Vakt itself is stopped or changed
- once a day: failed logins, high load and outgoing traffic

The alert texts are in Swedish.

## Settings

`/etc/vakt/config.json`, all optional except the first. Restart with `systemctl restart vakt`.

| Key | Meaning |
| --- | --- |
| `nyckel_sha256` | the fingerprint, set by the installer |
| `hem` | your home addresses, such as `["203.0.113.5"]`: no alerts for logins from there |
| `port` | local port, 8799 if not set |
| `dockge` | part of the Dockge container's name, `dockge` if not set |
| `docker_proxy` | part of the docker-socket-proxy container's name |
