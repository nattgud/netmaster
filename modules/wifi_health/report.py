"""What the page shows of the checks: one box with the tools on top and one result below, whichever tools were run.

Every finding says the same things in the same order: what it is, what it means, what to do, and behind a click the
measured values. So it can be read without knowing networks, and an IT technician still gets the numbers.

Reads the module's state (module.py) and changes nothing. web.js draws the sections that have a "view". A NetMaster that
cannot do that shows their "rows" as a plain list instead, so every row keeps its "label", "value" and "state".
"""
from __future__ import annotations

import time

AREAS = {   # area -> (name, what it looks at)
    "internet": ("Internet", "Delay, losses, name lookups (DNS), IPv6, packet size, and how the line behaves when it is full"),
    "lan": ("Cables and addresses", "Cable speed and faults, loops, who hands out addresses (DHCP) and address conflicts"),
    "routers": ("Routers and access points", "Every setting that affects speed and range, how fast they answer, and the channels"),
    "channels": ("Wi-Fi channels", "Who disturbs whom, how full the channels are, width and Zigbee"),
    "devices": ("Devices", "Who does not answer, who has a weak signal and who uses the whole connection"),
    "one": ("One device", "Everything about one device that does not work as it should"),
}
RANK = {"down": 0, "degraded": 1, "better": 2, "up": 3}


def clock(t: float) -> str:
    return time.strftime("%H:%M:%S", time.localtime(t))


def many(n: int, one: str, more: str) -> str:
    return one if n == 1 else more.replace("#", str(n))


def panel(m) -> dict:
    """m: the Module."""
    f, b, busy = m.found, m.better, m.busy
    p = {"id": "troubleshoot", "place": "network/internet", "place_label": "Troubleshoot", "wide": True, "title": "Check the network",
         "rows": [], "actions": [], "sections": []}
    if busy:
        p["progress"] = busy
    else:
        p["actions"] = [{"id": "check", "value": "all", "label": "Check everything", "style": "primary"}]
        if any(r["changed"] for r in m.radios()):
            p["actions"].append(m.button("put_back", "", "Put back how it was", "Yes, put it back"))
    if m.failed and not busy:
        p["rows"].append({"label": "The measurement failed", "value": m.failed, "state": "down"})
    for done in (m.verdict, m.tune_verdict):
        if done:
            p["rows"].append({"label": done[0], "value": done[1], "state": done[2]})
    signs = f["signs"] if f else []
    titles = {s["label"] for s in signs}
    better = [*b["do"], *(x for x in b["self"] if x["label"] not in titles)] if b else []
    p["sections"] = [overview(m, signs, better)]
    if m.tried or m.tuned:
        p["sections"].append({"id": "done", "title": "What NetMaster did", "open": True, "rows": m.tried + m.tuned})
    if not m.quiet:         # while NetMaster changes something, what was found before no longer holds
        if signs:
            p["sections"].append(faults(m, signs))
        if b:
            p["sections"] += improvements(m, better)
        if f:
            p["sections"].append({"id": "values", "view": "values", "title": "All measured values", "badge": many(len(f["checks"]), "1 value", "# values"),
                                  "areas": [[k, AREAS[k][0]] for k in AREAS], "rows": f["checks"]})
    p["sections"].append(compare(m))
    return p


def overview(m, signs: list[dict], better: list[dict]) -> dict:
    """The verdict in one sentence, and a tile per tool with its own button."""
    tiles = []
    for area, (name, what) in AREAS.items():
        fact = m.facts.get(area)
        bad = [s for s in signs if s["area"] == area and s["state"]]
        good = [x for x in better if x["area"] == area]
        state = "" if not fact else min([s["state"] for s in bad] + (["better"] if good else []) + ["up"], key=RANK.get)
        blind = fact and not bad and (area == "channels" and not fact["nets"] or area == "devices" and not m.groups)
        if blind and state == "up":
            state = ""
        says = [many(len(bad), "1 thing needs attention", "# things need attention")] if bad else []
        says += [many(len(good), "1 thing can be better", "# things can be better")] if good else []
        tiles.append({"id": area, "label": name, "what": what, "state": state, "value": " · ".join(says) or ("Not checked yet" if not fact else "Could not be measured" if blind else "Looks good"),
                      "short": m.found["short"].get(area, "") if fact and m.found else "", "why": m.why.get(area, "") if fact else "",
                      "at": f"Checked {clock(fact['at'])}" if fact else "",
                      "actions": [] if m.busy else [pick(m)] if area == "one" else [{"id": "check", "value": area, "label": "Check again" if fact else "Check"}]})
    row = lambda t: {"label": t["label"], "value": " · ".join(x for x in (t["value"], t["short"]) if x),
                     "state": "degraded" if t["state"] == "better" else t["state"], "actions": t["actions"]}
    return {"id": "tools", "view": "tools", "title": "Choose what to check", "open": True, "banner": banner(m, signs, better), "tiles": tiles, "rows": [row(t) for t in tiles]}


def pick(m) -> dict:
    """The button that checks one device, with the list to choose from. The one checked last is first."""
    last, ctx = m.facts.get("one", {}).get("mac"), m.ctx
    names = sorted(((d.get("name") or d.get("hostname") or d.get("vendor") or d["ip"], d["ip"], mac) for mac, d in ctx.devices().items() if d.get("ip") and d["ip"] != ctx.local_ip),
                   key=lambda x: (x[2] != last, x[0].lower()))
    return {"id": "check", "label": "Check", "options": [{"value": f"one:{mac}", "label": f"{name} ({ip})"} for name, ip, mac in names]}


def banner(m, signs: list[dict], better: list[dict]) -> dict:
    bad = [s for s in signs if s["state"]]
    down = sum(s["state"] == "down" for s in bad)
    if not m.facts:
        return {"state": "", "title": "Is something slow or not working?",
                "text": "Press Check everything if you do not know where to start. Each check brings in the others when they are needed. Takes about a minute, downloads at most 40 MB and changes nothing."}
    if m.quiet:
        return {"state": "", "title": "NetMaster is working on it", "text": "The result comes here when it is done."}
    if m.asked == "one" and "one" in m.facts:       # a question about one device gets an answer about that device
        mine = next((x for x in [*bad, *better] if x["area"] == "one"), None)
        if mine:
            return {"state": mine["state"] or "better", "title": mine["label"], "text": mine["value"]}
        return {"state": "up", "title": f"{m.facts['one']['name']} works as it should", "text": "It answers fast and nothing gets lost. If an app still has trouble, the fault is in the app or its service."}
    if down:
        return {"state": "down", "title": many(len(bad), "Something is wrong", "# things need attention"), "text": "Start with the first one below. The others may be a result of it."}
    if bad:
        return {"state": "degraded", "title": many(len(bad), "It works, but one thing needs attention", "It works, but # things need attention"), "text": "See below what it is and what to do."}
    if better:
        return {"state": "better", "title": "No faults found", "text": many(len(better), "One thing can be better. See below.", "# things can be better. See below.")}
    return {"state": "up", "title": "No faults found", "text": "Everything that was checked works, and NetMaster found no setting that would make a clear difference."}


def finding(x: dict, **more) -> dict:
    """One card. x is a sign, a piece of advice or a step from module.py."""
    return {"key": x.get("key") or x.get("label"), "area": AREAS[x["area"]][0], "label": x.get("text") or x["label"], "value": x.get("why") or x["value"],
            "more": x.get("more", []), "try": x.get("try", []), "tech": [[k, str(v)] for k, v in x.get("tech", ()) if v not in (None, "")], **more}


def faults(m, signs: list[dict]) -> dict:
    fix = m.offers and not m.busy
    return {"id": "faults", "view": "findings", "title": "Needs attention", "badge": str(len([s for s in signs if s["state"]])), "open": True,
            "actions": [m.button("fix", "", "Try to fix it", "Yes, start", style="primary")] if fix else [],
            "note": "NetMaster does the steps below in order and stops at the first that helps. Wi-Fi that is turned off is always turned on again." if m.offers else "",
            "steps": [{"label": o["text"], "value": o["takes"], "actions": [] if m.busy else [m.button("fix", o["key"], "Only this", "Yes, start")]} for o in m.offers],
            "rows": [finding(s, state=s["state"]) for s in signs]}


def changes(steps: list[dict]) -> list[list[str]]:
    """What changes in each router: [[router, "channel 44 → 100 · width 20 → 80 MHz"]]."""
    out: dict[str, list[str]] = {}
    for s in steps:
        out.setdefault(s["r"]["name"], []).append(s["text"])
    return [[k, " · ".join(v)] for k, v in out.items()]


def improvements(m, better: list[dict]) -> list[dict]:
    """Two sections at most: what is worth doing, and what has a downside. And what is right already."""
    b, out, blocked = m.better, [], m.troubled()

    def card(o: dict) -> dict:
        if "steps" not in o:        # advice: the user does it
            return finding(o, state=o["state"] or "better", by="You do this yourself")
        return finding(o, state="better", by="NetMaster can do this", plan=changes(o["steps"]), checks=[{"state": a, "label": b, "value": c} for a, b, c in o["checks"]],
                       actions=[] if m.busy or blocked else [m.button("optimize", o["key"], "Only this", "Yes, start")])

    if better:
        note = "Something is wrong with the network now. Check everything and fix that before you change anything here." if blocked else \
            "The Wi-Fi disappears for up to a minute while the router changes. NetMaster measures before and after, and puts it back if devices do not return." if b["do"] else ""
        out.append({"id": "better", "view": "findings", "title": "Can be better", "badge": str(len(better)), "open": True, "note": note,
                    "actions": [m.button("optimize", "", "Do it for me", "Yes, start", style="primary")] if b["do"] and not (m.busy or blocked) else [],
                    "rows": [card(o) for o in better]})
    if b["maybe"]:
        out.append({"id": "maybe", "view": "findings", "title": "Can be tried, but has a downside", "badge": str(len(b["maybe"])),
                    "note": "Not part of Do it for me. Try one at a time. NetMaster puts it back if devices do not return.", "rows": [card(o) for o in b["maybe"]]})
    if b["good"]:
        out.append({"id": "good", "title": "Already good", "badge": str(len(b["good"])), "rows": b["good"]})
    return out


def compare(m) -> dict:
    """Before and after something the user changed."""
    s = {"id": "compare", "title": "Have you changed something yourself? See if it helped", "open": bool(m.before), "rows": [], "actions": []}
    if not m.before:
        return s | {"note": "Measures before and after you change something, so you see if it made a difference.",
                    "actions": [] if m.busy else [{"id": "before", "label": "1. Measure before", "style": "primary"}]}
    if not m.busy:
        s["actions"] = [{"id": "after", "label": "Measure again" if m.after else "2. I have changed it, measure now", "style": "primary"},
                        {"id": "before", "label": "Start over from how it is now"}]
    if m.after:
        head, text, rows = m.compare()
        return s | {"badge": head, "note": text, "rows": rows}
    return s | {"badge": f"Measured before {clock(m.before['at'])}",
                "note": "Now change one thing and wait two minutes, so the devices have time to come back. Then measure again.",
                "rows": [{"label": g["label"], "value": f"{g['up']} of {g['of']} answer", "state": g["state"]} for g in m.before["groups"]]}
