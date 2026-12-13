# NetMaster

NetMaster watches your home network for disruptions and intruders. Open it from the sidebar; you are already logged in there.

## First start

A short guide checks the network settings and lets you install modules for your routers and services. Devices that show up during the first 30 minutes count as known.

Give the Home Assistant computer a fixed address (DHCP reservation) in your router if it does not have one.

## Open it on your phone, with notifications

Notifications come from NetMaster's own page, not from the Home Assistant app.

1. In NetMaster: choose a password under **Settings → Account**.
2. Here, on the **Configuration** tab: turn on **HTTPS on port 9181**. It needs a valid certificate in the `ssl` folder, for example from the *DuckDNS* or *Let's Encrypt* app. Restart NetMaster.
3. On the phone: open `https://<the name your certificate is for>:9181`, add it to the home screen, and press **Enable notifications**.

Without HTTPS, `http://<Home Assistant's address>:9180` works in any browser at home, but without notifications.

A renewed certificate is used after NetMaster has been restarted.

## Moving from a Windows computer

1. On the Windows computer: update NetMaster, then **Settings → Move or back up → Download backup**.
2. Here: **Settings → Move or back up → Restore**, and pick the file. Devices, settings, modules and passwords come along, and the history too unless you chose a file without it.
3. Check these, since the server has a new address:
   - Routers that send their log to NetMaster must send it to Home Assistant's address instead (UDP port 5140 unless you changed it).
   - Modules that connected to `localhost` or `127.0.0.1` need the old computer's address.
   - If NetMaster reaches the router through an access point or switch, fill in *Device the server is connected through* again.
4. Stop NetMaster on the Windows computer. Otherwise you get every alert twice.
5. Turn on notifications again on each phone, from the new address.

## Easy on the SD card and on Home Assistant

- Measurements and router logs are kept in memory and written together every 5 minutes. Alerts, devices and settings are saved at once. A power cut can lose the latest minutes of the graphs. Change it under **Settings → General → Storage**.
- NetMaster runs at low priority, so Home Assistant always goes first.
- The speed test runs once an hour. Change or turn it off under **Settings → General**.

## Good to know

- *Programs on the server* only exists in the Windows version.
- The app uses Home Assistant's network directly. It has to, to see ARP and DHCP traffic.
- It is stopped for a moment while Home Assistant makes a backup. The backup includes the saved passwords of your routers and services.
- Forgot the password? Open NetMaster from the sidebar and choose a new one under **Settings → Account**.
