"""The best settings for the whole home at once, as one plan per band.

No setting is judged alone. A wider channel takes more space, so it can only be right together with the channels of all the
other routers; a faster mode is only right if the devices on that router can follow. So every possible plan is scored as
a whole (see score()), and a setting is only suggested after everything it affects has been looked at: our own routers, the
neighbours, Zigbee, range extenders, and which devices use that Wi-Fi. What was looked at is shown with the plan.

Only calculates: module.py collects the facts ("home"), and makes the changes.

home = {"radios":  the routers' own answers (wifi_settings()), each with "users": {"n", "smart", "fast", "weak"} or None when it is not known,
        "fixed":   own access points NetMaster cannot control: [{"ch", "name", "band"}],
        "foreign": networks of others: [{"ch", "signal"}], "heard": did this computer hear any Wi-Fi at all,
        "zigbee":  its channel or None, "extenders": {(host, band)} that have a range extender behind them,
        "old": {(host, band)} with security that faster Wi-Fi does not allow, "refused": {"host|band|what|value"}}
"""
from __future__ import annotations

import itertools
import math

BANDS = {"2g": "2.4 GHz", "5g": "5 GHz"}
CAP = {"20": 1, "40": 2, "80": 4, "160": 8}     # how much a channel of that width can carry
SPACE = ((36, 64), (100, 144), (149, 177))      # where 5 GHz channels lie next to each other
RADAR = range(50, 145)          # shared with radar: the router listens first, and some devices cannot see them
USUAL = {*range(36, 65, 4), *range(100, 113, 4)}        # what nearly all routers can use, when this one does not tell
WEATHER = {120, 124, 128}       # the router has to listen for ten minutes before it may use these
WORTH = 0.4                     # how much better a plan must be, in doublings of speed. Below that a change is only trouble
MOVE, WIDEN, RADAR_COST = 0.15, 0.05, 0.35      # what a change costs, in the same unit
SMART_MOVE = 0.02               # and for each smart home device that has to find the Wi-Fi again
MANY_FAST = 2                   # sending to several at once needs at least this many that can take part

# Settings of one router that hardly affect anything else: name -> (the value it should have, what the user reads)
PLAIN = {"wmm": ("on", "WMM on"), "shortgi": ("on", "Short GI on"), "beamforming": ("on", "beamforming on"), "beacon": ("100", "normal beacon interval (100)"),
         "dtim": ("1", "normal DTIM interval (1)"), "rts": ("2346", "normal RTS threshold (2346)"), "frag": ("2346", "normal fragment size (2346)")}
FINE = {"rts": ("2347",), "dtim": ("2", "3")}
# Those that only help modern devices, and can trouble simple ones
MODERN = {"mu_mimo": ("on", "MU-MIMO"), "ofdma": ("on", "OFDMA"), "ofdma_mimo": ("all", "OFDMA and MU-MIMO"), "airtime": ("on", "Airtime Fairness"), "twt": ("on", "Target Wake Time")}
NAMES = {"wmm": "WMM", "shortgi": "Short GI", "beamforming": "beamforming", "beacon": "beacon", "dtim": "DTIM", "rts": "RTS", "frag": "fragments", "modern": "Wi-Fi 4"}


def block(ch: int, width) -> set[int]:
    """The 20 MHz channels that a 5 GHz network takes up."""
    n = CAP.get(str(width), 4)
    first = next((a for a, b in SPACE if a <= ch <= b), ch)
    start = first + (ch - first) // (4 * n) * 4 * n
    return {start + 4 * i for i in range(n)}


def clash(band: str, a: tuple, b: tuple) -> float:
    """How much two networks (channel, width) disturb each other: 0 = not at all, 1 = they take turns, more = they do not
    hear that they should take turns."""
    if band == "2g":
        reach = 5 + 2 * ("40" in (str(a[1]), str(b[1])))
        return 1 if a[0] == b[0] else 2 if abs(a[0] - b[0]) < reach else 0
    return 0 if not block(*a) & block(*b) else 1 if a[0] == b[0] else 1.5


def loud(signal) -> float:
    """How much of the time a neighbour takes, from how strong it is here."""
    return 0.3 if signal is None else 0.8 if signal >= -67 else 0.4 if signal >= -78 else 0.1 if signal >= -88 else 0


def zigbee_near(zigbee: int | None, ch: int, width="20") -> bool:
    return bool(zigbee) and abs(2405 + 5 * (zigbee - 11) - (2407 + 5 * ch)) < (21 if str(width) == "40" else 11)


def refused(home: dict, r: dict, what: str, value) -> bool:
    """Has this router already said no to it, or to every change of it?"""
    return what in (r.get("locked") or ()) or f"{r['host']}|{r['band']}|{what}|{value}" in home["refused"]


def users(r: dict, what: str) -> int:
    return (r.get("users") or {}).get(what, 0)


def alone(band: str, home: dict, me: tuple, fixed: list[tuple]) -> float:
    """What disturbs a network with this channel and width, apart from our own routers."""
    load = sum(clash(band, me, x) for x in fixed)
    load += sum(loud(n.get("signal")) * clash(band, me, (n["ch"], "20" if band == "2g" else "80")) for n in home["foreign"] if (n["ch"] <= 14) == (band == "2g"))
    return load + (band == "2g" and zigbee_near(home["zigbee"], *me))


def gain(band: str, me: tuple, load: float) -> float:
    """The speed devices get, in doublings."""
    return math.log2((1 if band == "2g" else CAP.get(str(me[1]), 4)) / (1 + load))


def choices(band: str, home: dict, r: dict, crowded: bool) -> list[tuple]:
    """(channel, width) this router can have. The first is what it has now."""
    now, offers = (r["now"], r["width"]), r.get("channels")
    no = lambda what, v: refused(home, r, what, v)
    if band == "2g":
        width = "20" if crowded and r["wide"] and not no("width", "20") else r["width"]
        out = [(c, width) for c in (1, 6, 11) if (offers is None or str(c) in offers) and not no("channel", c)]
        return [now, *(x for x in [(r["now"], width), *out] if x != now)]
    widths = [w for w in ("40", "80") if CAP[w] > CAP.get(str(r["width"]), 4) and w in (r.get("widths") or ("40", "80")) and not no("width", w)]
    # narrower only when there is no other way to get out of each other's way
    widths += [w for w in ("40",) if str(r["width"]) == "80" and w in (r.get("widths") or ("40",)) and not no("width", w)]
    # an extender has to follow its router, and may not be able to use the channels shared with radar
    tied, out = (r["host"], band) in home["extenders"], []
    radar = not tied and not any(no("channel", c) for c in RADAR)       # a router that refused one of them has none of them
    can = lambda c: (str(c) in offers if offers is not None else c in USUAL) and (radar or c not in RADAR) and not no("channel", c)
    for w in [r["width"], *widths]:
        size = 4 * CAP.get(str(w), 4)
        for a, b in SPACE:
            for c in range(a, b - size + 5, size):
                space = block(c, w)
                if r["now"] in space:
                    out.append((r["now"], w))       # the same space: no reason to change the number
                elif can(c) and not space & WEATHER:
                    out.append((c, w))
    return [now, *(x for x in dict.fromkeys(out) if x != now)]


def best(band: str, home: dict) -> tuple[list[dict], list[tuple], list[tuple]]:
    """(the radios on this band, how they are now, how they should be)."""
    radios = [r for r in home["radios"] if r["band"][:2] == band and r["now"]]
    others = [(x["ch"], "20" if band == "2g" else "80") for x in home["fixed"] if x["band"] == band]
    crowded = len(radios) + len(others) > 1 or bool(home["zigbee"]) or any(n["ch"] <= 14 for n in home["foreign"])
    sets, now = [choices(band, home, r, crowded) for r in radios], [(r["now"], r["width"]) for r in radios]

    lone = {x: alone(band, home, x, others) for lst in sets for x in lst}       # the same for every combination
    pair = {(a, b): clash(band, a, b) for a in lone for b in lone}

    had = overlaps(band, [*now, *others])

    def worth(state: list[tuple]) -> float:
        """All routers together. Those with many devices count more."""
        s = sum(gain(band, me, lone[me] + sum(pair[me, x] for j, x in enumerate(state) if j != i)) * (1 + min(users(r, "n"), 10) / 10)
                for i, (r, me) in enumerate(zip(radios, state)))
        for r, old, new in zip(radios, now, state):
            if new[0] != old[0]:
                s -= MOVE + (SMART_MOVE * min(users(r, "smart"), 15) if band == "2g" else 0)
                if band == "5g" and new[0] in RADAR and old[0] not in RADAR:
                    s -= RADAR_COST * (1 + min(users(r, "n"), 10) / 10)
            if new[1] != old[1]:
                s -= 0 if band == "2g" else WIDEN if CAP.get(str(new[1]), 4) > CAP.get(str(old[1]), 4) else MOVE
        if overlaps(band, [*state, *others]) > had:     # never more routers in each other's way than before, whatever speed it promises
            s -= 100
        if band == "2g":        # 40 MHz takes most of the band from everyone, which the speed of one router does not show
            s -= sum(crowded and r["wide"] and str(x[1]) != "20" for r, x in zip(radios, state))
        return s

    # Two routers at a time until nothing gets better: as good as trying everything, and quick also with many routers
    state, top = now[:], worth(now)
    base, groups = top, list(itertools.combinations(range(len(radios)), 2)) or [(i,) for i in range(len(radios))]
    for _ in range(6):
        was = top
        for g in groups:
            for pick in itertools.product(*(sets[i] for i in g)):
                trial = state[:]
                for i, x in zip(g, pick):
                    trial[i] = x
                if (w := worth(trial)) > top + 1e-9:
                    state, top = trial, w
        if top == was:
            break
    return radios, now, state if top - base >= WORTH else now


def crowd(home: dict, band: str) -> int:
    """How many pairs of our own networks share space as it is now."""
    return overlaps(band, [*((r["now"], r["width"]) for r in home["radios"] if r["band"][:2] == band and r["now"]),
                           *((x["ch"], "20" if band == "2g" else "80") for x in home["fixed"] if x["band"] == band)])


def overlaps(band: str, state: list[tuple]) -> int:
    """How many pairs of our own routers share space."""
    return sum(clash(band, a, b) > 0 for a, b in itertools.combinations(state, 2))


def count(n: int, one: str, more: str) -> str:
    return one if n == 1 else more.replace("#", str(n))


def make(home: dict) -> dict:
    """{"do": plans, "maybe": plans with a downside, "self": what the user has to do, "good": what is right already}."""
    out = {"do": [], "maybe": [], "self": [], "good": []}
    for r in home["radios"]:
        if "channel" in (r.get("locked") or ()):
            out["self"].append({"area": "channels", "label": f"{r['name']} {BANDS.get(r['band'], '')}".strip(), "value": "This router does not let NetMaster change the channel, so it stays where it is", "state": "", "tech": []})
    good = lambda area, label, value: out["good"].append({"area": area, "label": label, "value": value, "state": "up", "tech": []})
    after = {}          # host -> the 5 GHz channel it will have
    for band, label in BANDS.items():
        radios, now, then = best(band, home)
        fixed = [x for x in home["fixed"] if x["band"] == band]
        others = [(x["ch"], "20" if band == "2g" else "80") for x in fixed]
        steps, why, checks = [], [], []
        moved = [i for i in range(len(radios)) if then[i][0] != now[i][0]]
        for i, r in enumerate(radios):
            name, changes = f"{r['name']} {label}", []
            if i in moved:
                changes.append(("channel", str(then[i][0]), f"channel {now[i][0]} → {then[i][0]}"))
            elif r.get("channel") == "auto" and not refused(home, r, "channel", now[i][0]) and then != now and len(radios) + len(fixed) > 1:
                changes.append(("channel", str(now[i][0]), f"stays on channel {now[i][0]}"))     # or it could move into another one's space later
            if then[i][1] != now[i][1]:
                changes.append(("width", str(then[i][1]), f"width {now[i][1]} → {then[i][1]} MHz"))
            if r["more"].get("modern") == "off" and not refused(home, r, "modern", "on"):
                if (r["host"], r["band"]) in home["old"]:
                    out["self"].append({"area": "routers", "label": f"Old security on {name}", "value": "Faster Wi-Fi needs WPA2 with AES. Change the security in the router first.", "state": "degraded", "tech": []})
                    changes = [c for c in changes if c[0] != "width"]
                    then[i] = (then[i][0], now[i][1])
                else:
                    changes.append(("modern", "on", "faster Wi-Fi on"))
            if r.get("power") in ("low", "middle"):
                shared = any(clash(band, then[i], x) for j, x in enumerate([*then, *others]) if j != i)
                near = band == "2g" and zigbee_near(home["zigbee"], *then[i])
                if shared or near:
                    good("routers", name, "the signal is kept lower: stronger would disturb your other routers" if shared else "the signal is kept lower: stronger would disturb Zigbee")
                elif (r["power"] == "low" or users(r, "weak")) and not refused(home, r, "power", "high"):
                    changes.append(("power", "high", "stronger signal"))
            changes += settings(home, r, name, good)
            if not any(c[0] in ("channel", "width") for c in changes):
                good("channels", name, f"channel {now[i][0]} is a good choice")
            steps += [{"r": r, "what": w, "to": to, "from": str(r["more"].get(w) if w in r["more"] else r.get(w)), "text": t} for w, to, t in changes]
            if band == "5g":
                after[r["host"]] = then[i][0]
        if steps:
            before, left = overlaps(band, [*now, *others]), overlaps(band, [*then, *others])
            wider = any(CAP.get(str(b[1]), 4) > CAP.get(str(a[1]), 4) for a, b in zip(now, then)) and band == "5g"
            if left < before:
                why.append("Your own routers disturb each other now. This gives them more space each.")
            elif moved and not wider:
                why.append("Moves away from what disturbs it.")
            if wider:
                why.append("Wider channels give phones and computers nearby more speed, and there is room for it.")
            if band == "2g" and any(s["what"] == "width" for s in steps):
                why.append("40 MHz takes most of the band, so networks disturb each other more. 20 MHz is steadier, above all for smart home devices.")
            if any(s["what"] == "modern" for s in steps):
                why.append("The old kind of Wi-Fi gives at most 54 Mbit/s, and slow devices hold up all the others.")
            if not why:
                why.append("Small settings that make the Wi-Fi reach further or work faster.")
            checks = look(band, home, radios, then, [*then, *others], left, steps)
            out["do"].append({"key": band, "area": "channels" if any(s["what"] in ("channel", "width") for s in steps) else "routers", "text": f"Better Wi-Fi on {label}",
                              "why": why[0], "more": why[1:], "steps": steps, "checks": checks, "band": band, "left": left})
        # the widest channel: only where nothing at all is in the way
        for i, r in enumerate(radios):
            if band == "5g" and str(then[i][1]) == "80" and "160" in (r.get("widths") or ()) and then[i] == now[i] and not refused(home, r, "width", "160"):
                wide = (then[i][0], "160")
                if home["heard"] and not any(clash(band, wide, x) for j, x in enumerate([*then, *others]) if j != i) and \
                        not any(clash(band, wide, x) for j, x in enumerate(now) if j != i) and \
                        not any(loud(n.get("signal")) >= 0.1 and clash(band, wide, (n["ch"], "80")) for n in home["foreign"] if n["ch"] > 14) and (r["host"], "5g") not in home["extenders"]:
                    out["maybe"].append({"key": f"{r['host']}:160", "area": "channels", "text": f"Widest channel (160 MHz) on {r['name']} {label}", "band": band, "left": crowd(home, band),
                                         "why": "Doubles the top speed for the newest devices close by. It reaches less far and shares space with radar, so it can go quiet for a minute.", "more": [],
                                         "steps": [{"r": r, "what": "width", "to": "160", "from": "80", "text": "width 80 → 160 MHz"}],
                                         "checks": [("up", "Your own routers", "none of them uses that space"), ("up", "Neighbours", "none of them uses that space")]})
        # access points that NetMaster cannot control: what fits with everything else
        for x in fixed:
            if band != "2g":
                continue
            rest = [*then, *((y["ch"], "20") for y in fixed if y is not x)]
            have = {c: gain(band, (c, "20"), alone(band, home, (c, "20"), rest)) for c in (x["ch"], 1, 6, 11)}
            top = max(have, key=have.get)
            if have[top] - have[x["ch"]] >= WORTH + MOVE:
                out["self"].append({"area": "channels", "label": f"Channel {x['ch']} → {top} on {x['name']} {label}", "value": "It shares space with something else now. Change it in that router's settings.", "state": "", "tech": []})
            else:
                good("channels", f"{x['name']} {label}", f"channel {x['ch']} is a good choice")
    steps = []
    for r in home["radios"]:
        if r["band"] != "all":
            continue
        steps += [{"r": r, "what": w, "to": to, "from": str(r["more"].get(w)), "text": t} for w, to, t in settings(home, r, r["name"], good)]
        if r["more"].get("zerowait") == "off" and after.get(r["host"], 0) in RADAR and not refused(home, r, "zerowait", "on"):
            steps.append({"r": r, "what": "zerowait", "to": "on", "from": "off", "text": "Zero-Wait DFS on"})
        if r["more"].get("boost") == "off" and not refused(home, r, "boost", "on"):
            out["maybe"].append({"key": f"{r['host']}:boost", "area": "routers", "text": f"Turn on NAT Boost on {r['name']}", "more": [], "checks": [],
                                 "why": "The router passes internet traffic on in hardware, which matters with a fast connection. It restarts, and its own traffic control (QoS) may stop working.",
                                 "steps": [{"r": r, "what": "boost", "to": "on", "from": "off", "text": "NAT Boost on"}]})
        if r["more"].get("smart") == "on":
            out["self"].append({"area": "routers", "label": f"Smart Connect is on in {r['name']}", "state": "", "tech": [],
                                "value": "Both bands have the same name and the router chooses for each device. If smart home devices have trouble connecting, turn it off in the router."})
    if steps:
        out["do"].append({"key": "all", "area": "routers", "text": "Better settings for the whole router", "why": "Small settings that make the Wi-Fi reach further or work faster.", "more": [],
                          "steps": steps, "checks": [devices(list({s["r"]["host"]: s["r"] for s in steps}.values()))]})
    return out


def settings(home: dict, r: dict, name: str, good) -> list[tuple]:
    """(setting, value, text) that should change on one radio, or for a whole router (band "all")."""
    out, fine = [], []
    for key, value in r["more"].items():
        plain = key.removeprefix("all_")
        if plain == "modern" and value == "on":
            fine.append(NAMES["modern"])
        elif plain in PLAIN:
            want, text = PLAIN[plain]
            if refused(home, r, key, want):
                continue
            if value == want or value in FINE.get(plain, ()):
                fine.append(NAMES[plain])
            elif plain == "wmm" and r["more"].get("modern") == "off":
                pass
            else:
                out.append((key, want, text))
        elif plain in MODERN:
            want, text = MODERN[plain]
            if refused(home, r, key, want):
                continue
            if value == want:
                fine.append(text)
            elif r["band"] == "2g" and plain != "airtime" or r.get("users") is None:
                pass        # does nothing for simple devices on 2.4 GHz, or nobody knows who it would affect: not worth suggesting
            elif plain in ("airtime", "ofdma", "ofdma_mimo", "twt") and r["band"] in ("2g", "all") and users(r, "smart"):
                good("routers", name, f"{text} is left off · it can trouble simple smart home devices, and you have {users(r, 'smart')} here")
            elif plain != "twt" and users(r, "fast") >= MANY_FAST:
                out.append((key, want, f"{text} on"))
    if fine:
        good("routers", name, "right already: " + ", ".join(fine))
    return out


def devices(radios: list[dict]) -> tuple[str, str, str]:
    """What happens to those that use these routers."""
    if all(r.get("users") is None for r in radios):
        return "", "Devices", "the router does not tell which devices use it"
    n, smart = sum(users(r, "n") for r in radios), sum(users(r, "smart") for r in radios)
    return "up", "Devices", count(n, "1 device reconnects", "# devices reconnect") + (" · " + count(smart, "1 of them is a smart home device, and it still fits", "# of them are smart home devices, and they still fit") if smart else "") + (
        " · a router does not tell which devices use it" if any(r.get("users") is None for r in radios) else "")


def look(band: str, home: dict, radios: list[dict], then: list[tuple], everyone: list[tuple], left: int, steps: list[dict]) -> list[tuple[str, str, str]]:
    """What was looked at before this plan was suggested: (state, what, result)."""
    out, touched = [], {s["r"]["host"] for s in steps}
    mine = [(r, x) for r, x in zip(radios, then) if r["host"] in touched]
    stuck = next((x["name"] for x in home["fixed"] if x["band"] == band and any(clash(band, (x["ch"], "20" if band == "2g" else "80"), t) for t in then)), None)
    if left and stuck:
        out.append(("degraded", "Your own routers", f"{stuck} is still in the way, and NetMaster cannot control it"))
    elif len(everyone) > 1:
        out.append(("degraded", "Your own routers", count(left, "1 pair still shares space, there is not room for all", "# pairs still share space, there is not room for all")) if left else
                   ("up", "Your own routers", "none of them disturbs another afterwards"))
    for name in dict.fromkeys(s["r"]["name"] for s in steps if "proven" in s["r"] and s["what"] not in s["r"]["proven"]):
        out.append(("", name, "NetMaster has not changed this here before, so it checks that the router takes it"))
    near = sum(loud(n.get("signal")) >= 0.4 and any(clash(band, x, (n["ch"], "20" if band == "2g" else "80")) for _, x in mine) for n in home["foreign"] if (n["ch"] <= 14) == (band == "2g"))
    out.append(("", "Neighbours", "not known, NetMaster's computer hears no Wi-Fi") if not home["heard"] else
               ("up", "Neighbours", "no strong network in the same space") if not near else
               ("degraded", "Neighbours", count(near, "1 strong network in the same space, the rest of the band is no better", "# strong networks in the same space, the rest of the band is no better")))
    if band == "5g":
        out.append(("up", "Zigbee", "not affected, it uses 2.4 GHz"))
    elif not home["zigbee"]:
        out.append(("", "Zigbee", "no Zigbee network that NetMaster knows of"))
    elif any(zigbee_near(home["zigbee"], *x) for x in then):
        out.append(("degraded", "Zigbee", f"still shares space with channel {home['zigbee']}, there is no better place"))
    else:
        out.append(("up", "Zigbee", f"its channel {home['zigbee']} stays free"))
    out.append(devices([r for r, _ in mine]))
    if any(s["what"] == "channel" and int(s["to"]) in RADAR and s["r"]["now"] not in RADAR for s in steps) and band == "5g":
        out.append(("degraded", "Radar", "the new channel is shared with radar · the router listens for a minute first, and a few older devices cannot use it"))
    if any((h, band) in home["extenders"] for h in touched):
        out.append(("up", "Range extender", "follows by itself, and is kept to channels it can use"))
    if any(s["what"] == "modern" for s in steps):
        out.append(("up", "Old devices", "can still connect"))
    return out
