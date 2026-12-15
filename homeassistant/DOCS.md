# NetMaster

NetMaster watches your home network for disruptions and intruders. Open it from the sidebar; you are already logged in there.

## First start

A short guide checks the network settings and lets you install modules for your routers and services. Devices that show up during the first 30 minutes count as known.

Give the Home Assistant computer a fixed address (DHCP reservation) in your router if it does not have one.

## Notifications on your phone

1. Install the *Home Assistant* app on the phone, log in and allow notifications.
2. In NetMaster: **Settings → Notifications**. Tick the phones that should get notifications, and press **Send test**.

This needs no certificate, and works away from home too. A tap on the notification opens NetMaster in Home Assistant. Critical alerts can also sound when the phone is silent. What to notify about is chosen under **What to notify about**, the same for all phones.

NetMaster has access to Home Assistant's API for this. It only uses it to find your phones and send to them.

## Open it outside Home Assistant (optional)

1. In NetMaster: choose a password under **Settings → Account and access**.
2. Open `http://<Home Assistant's address>:9180` in a browser at home.

To get notifications without the Home Assistant app, NetMaster's own page needs HTTPS: turn on **HTTPS on port 9181** on the **Configuration** tab here. It needs a valid certificate in the `ssl` folder, for example from the *DuckDNS* or *Let's Encrypt* app. Restart NetMaster, open `https://<the name your certificate is for>:9181` on the phone, add it to the home screen, and press **Enable notifications**. Use only one of the two ways on each phone, or every notification comes twice.

A renewed certificate is used after NetMaster has been restarted.

## Moving from a Windows computer

1. On the Windows computer: update NetMaster, then **Settings → Server and backup → Download backup**.
2. Here: **Settings → Server and backup → Restore**, and pick the file. Devices, settings, modules and passwords come along, and the history too unless you chose a file without it.
3. Check these, since the server has a new address:
   - Routers that send their log to NetMaster must send it to Home Assistant's address instead (UDP port 5140 unless you changed it).
   - Modules that connected to `localhost` or `127.0.0.1` need the old computer's address.
   - If NetMaster reaches the router through an access point or switch, fill in *Device the server is connected through* again.
4. Stop NetMaster on the Windows computer. Otherwise you get every alert twice.
5. Choose which phones get notifications, see above. Remove the old NetMaster app from their home screens.

## Updates

**Settings → Updates** in NetMaster lists new versions of NetMaster and of your modules. Modules update right there. Home Assistant does not let an app update itself, so for NetMaster the button opens its page in Home Assistant, where you press **Update**.

## Easy on the SD card and on Home Assistant

- Measurements and router logs are kept in memory and written together every 5 minutes. Alerts, devices and settings are saved at once. A power cut can lose the latest minutes of the graphs. Change it under **Settings → Server and backup → Storage**.
- NetMaster runs at low priority, so Home Assistant always goes first.
- The speed test runs once an hour. Change or turn it off under **Settings → Network and measurements**.

## Good to know

- *Programs on the server* only exists in the Windows version.
- The app uses Home Assistant's network directly. It has to, to see ARP and DHCP traffic.
- It is stopped for a moment while Home Assistant makes a backup. The backup includes the saved passwords of your routers and services.
- Forgot the password? Open NetMaster from the sidebar and choose a new one under **Settings → Account and access**.
