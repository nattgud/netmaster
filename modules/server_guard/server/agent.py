#!/usr/bin/env python3
"""Serverdelen av NetMasters modul Server guard: läser loggar och nuläge. NetMaster hemma hämtar larmen.

Blockerar, stänger och ändrar aldrig något på servern, utom sig själv när NetMaster ber om en uppdatering.
  agent.py                kör övervakningen (startas av systemd)
  agent.py --stoppad      noterar att övervakningen stoppats
  agent.py --uppdaterad   noterar att install.sh har bytt programmets egna filer
  agent.py --nulage       skriver ut det sparade nuläget
  agent.py --godkann      markerar det sparade nuläget som godkänt
"""
import collections, datetime, glob, hashlib, hmac, http.server, ipaddress, json, os, pwd, queue, re
import shutil, socket, subprocess, sys, threading, time, urllib.parse

VERSION = "1.2.0"  # höj även AGENT i module.py: det är så NetMaster vet att det finns en ny
NAME = "netmaster-server-guard"
CONF = os.environ.get("GUARD_CONF", "/etc/%s/config.json" % NAME)
DATA = os.environ.get("GUARD_DATA", "/var/lib/" + NAME)
INSTALLER = "/opt/%s/install.sh" % NAME
UPDATE = DATA + "/update.json"  # finns medan en uppdatering pågår, och efter en som misslyckades
LOCKFILE = "/usr/local/sbin/docker-proxy-lock"  # valfri: kan ange hemadressen som HOME_IP=...
AUTHLOG, HESTIALOG, AUDITLOG = "/var/log/auth.log", "/usr/local/hestia/log/auth.log", "/var/log/audit/audit.log"
AUDITRULES = "/etc/audit/rules.d/%s.rules" % NAME
DAY = 86400
MAX_CATCHUP = 20_000_000  # hoppa aldrig bakåt mer än så här långt i en logg

lock = threading.RLock()
outbox = queue.Queue()
beats = {}
audit_recent = collections.deque(maxlen=200)


def log(*a):
    print(*a, flush=True)


def load(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return default
    except ValueError:
        log("Kunde inte läsa", path, "- börjar om")
        return default


def save(path, obj):
    tmp = path + ".ny"
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(obj, f, indent=1, ensure_ascii=False)
    os.replace(tmp, path)


cfg = load(CONF, {})
state = load(DATA + "/state.json", {})
for k, v in {"approved": {}, "pending": {}, "sent": {}, "tails": {}, "containers": [], "day": {}, "history": [], "larm": [], "nr": 0, "stopped": 0}.items():
    state.setdefault(k, v)
base = load(DATA + "/baseline.json", {})


def save_state():
    with lock:
        save(DATA + "/state.json", state)


def run(*cmd, timeout=20):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout).stdout
    except (subprocess.TimeoutExpired, OSError) as e:
        log("Kommandot misslyckades:", cmd[0], type(e).__name__)
        return ""


def clean(s, n=160):
    """Text från främlingar: bara synliga tecken och begränsad längd."""
    return "".join(c if c.isprintable() else " " for c in str(s))[:n]


# ---------- adresser ----------
def norm_ip(ip):
    ip = ip.strip("[]").split("%")[0]
    return ip[7:] if ip.lower().startswith("::ffff:") else ip


def ip_key(ip):
    """IPv6 byter ofta sista halvan, så där godkänns hela hushållets block."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    return str(ipaddress.ip_network(ip + "/64", strict=False)) if a.version == 6 else ip


def home_ips():
    """Hemmets adresser: "hem" i inställningarna, plus den som står i dockerlåset om det finns."""
    out = {norm_ip(str(x)) for x in cfg.get("hem", [])}
    try:
        with open(LOCKFILE) as f:
            m = re.search(r"^HOME_IP=([0-9a-fA-F.:]+)", f.read(), re.M)
        if m:
            out.add(m.group(1))
    except OSError:
        pass
    return out


def trusted(ip):
    if ip in home_ips() or ip in ("127.0.0.1", "::1"):
        return True
    with lock:
        return state["approved"].get(ip_key(ip), 0) > time.time()


places = {}


def place(ip):
    try:
        if not ipaddress.ip_address(ip).is_global:
            return "servern själv eller dess interna nät"
    except ValueError:
        return "okänd"
    if ip not in places:
        out = run("whois", "--", ip, timeout=8)
        f = lambda names: next((m.group(1).strip() for n in names
                                for m in [re.search(r"^%s:\s*(\S.*)$" % n, out, re.M | re.I)] if m), "")
        got = [x for x in (f(["country"]).upper()[:2], f(["org-name", "orgname", "descr", "netname"])) if x]
        if len(places) > 500:
            places.clear()
        if not got:
            return "okänd"
        places[ip] = clean(", ".join(got), 80)
    return places[ip]


# ---------- larm ----------
def alarm(typ, key, title, what, advice, ip="", button=False, high=True):
    now = time.time()
    with lock:
        day()["alarms"] = day().get("alarms", 0) + 1
        s = state["sent"].get(key)
        if s and now - s["t"] < 300:
            s["dolda"] += 1
            return
        if s and s["dolda"]:
            what += " (hände %d gånger till sedan förra larmet)" % s["dolda"]
        state["sent"] = {k: v for k, v in state["sent"].items() if now - v["t"] < DAY}
        state["sent"][key] = {"t": now, "dolda": 0}
    outbox.put(dict(typ=typ, allvar="hog" if high else "lag", titel=clean(title, 100), vad=clean(what, 600), tid=now,
                    adress=ip, rad=clean(advice, 400), knapp=button))


new_alarm = threading.Condition(lock)


def sender():
    """Gör larmen färdiga och lägger dem i kö tills NetMaster har hämtat dem."""
    while True:
        beats["sender"] = time.time()
        try:
            a = outbox.get(timeout=20)
        except queue.Empty:
            continue
        a["nar"] = datetime.datetime.fromtimestamp(a.pop("tid")).strftime("%Y-%m-%d %H:%M:%S")
        a["plats"] = place(a["adress"]) if a["adress"] else ""
        log("LARM" if a["allvar"] == "hog" else "INFO", a["typ"], a["titel"], "|", a["vad"], "|", a["adress"])
        with new_alarm:
            state["nr"] += 1
            a["id"] = state["nr"]
            state["larm"] = (state["larm"] + [a])[-200:]
            if a["knapp"]:
                state["pending"] = {k: v for k, v in state["pending"].items() if v["till"] > time.time()}
                state["pending"][str(a["id"])] = {"ip": a["adress"], "till": time.time() + DAY}
            save_state()
            new_alarm.notify_all()


# ---------- loggläsning ----------
def tail(name, find_path, handle):
    """Följer en logg. Läser bara nya rader och minns var den slutade."""
    f = ino = path = None
    missing = False
    checked = saved = 0
    buf = b""
    while True:
        beats["tail " + name] = now = time.time()
        try:
            if now - checked > 10:
                checked = now
                p = find_path()
                st = os.stat(p) if p else None
                if st and (f is None or st.st_ino != ino or st.st_size < f.tell()):
                    if f:
                        for line in f.read(MAX_CATCHUP).split(b"\n"):
                            handle(line.decode(errors="replace"))
                        f.close()
                    old = state["tails"].get(name)
                    f, ino, path, buf = open(p, "rb"), st.st_ino, p, b""
                    if not old:
                        pos = st.st_size            # allra första starten: bara nytt
                    elif old[0] == ino and old[1] <= st.st_size:
                        pos = old[1]
                    else:
                        pos = 0                     # ny fil efter byte av logg
                    if st.st_size - pos > MAX_CATCHUP:
                        pos = st.st_size
                        log("Hoppar till slutet av", name)
                    f.seek(pos)
                    with lock:
                        state["tails"][name] = [ino, pos]
            data = f.read(1_000_000) if f else b""
            if data:
                buf += data
                *lines, buf = buf.split(b"\n")
                for line in lines:
                    try:
                        handle(line.decode(errors="replace"))
                    except Exception as e:
                        log("Fel vid läsning av rad i", name, repr(e))
                buf = buf[-100_000:]
                with lock:
                    state["tails"][name] = [ino, f.tell() - len(buf)]
            if now - saved > 30:
                saved = now
                save_state()
            if len(data) < 1_000_000:
                time.sleep(1)
        except OSError as e:
            if not missing:
                log("Kan inte läsa", name, type(e).__name__)
            f, missing = None, True
            time.sleep(10)


def ssh_journal():
    """För servrar utan auth.log: läser inloggningarna ur systemets journal."""
    since = max(state.get("alive", 0), time.time() - DAY) if state.get("alive") else time.time()
    while True:
        p = subprocess.Popen(["journalctl", "-f", "-q", "-o", "short", "-t", "sshd", "-t", "sshd-session", "--since", "@%d" % since],
                             stdout=subprocess.PIPE, text=True, errors="replace")
        for line in p.stdout:
            try:
                on_ssh(line)
            except Exception as e:
                log("Fel vid läsning av journalen", repr(e))
        since = time.time() - 10
        time.sleep(5)


def docker_log(match):
    def find():
        cid = run("docker", "ps", "-aq", "--no-trunc", "--filter", "name=" + match).split()
        return "/var/lib/docker/containers/%s/%s-json.log" % (cid[0], cid[0]) if cid else None
    return find


def docker_text(line):
    try:
        return json.loads(line)["log"]
    except (ValueError, KeyError, TypeError):
        return ""


def count(kind, ip="", n=1):
    with lock:
        d = day().setdefault("fails", {})
        d[kind] = d.get(kind, 0) + n
        if ip:
            t = day().setdefault("fail_ips", {})
            if ip in t or len(t) < 2000:
                t[ip] = t.get(ip, 0) + n


# Förankrade i radens början: ett användarnamn som någon provar får innehålla vad som helst, även "Accepted ...".
SSHD = r"^(?:\S+ +\d+ [\d:]+|\d{4}-\S+) \S+ sshd(?:-session)?\[\d+\]: "
SSH_OK = re.compile(SSHD + r"Accepted (\S+) for (\S+) from (\S+) port \d+ ssh2(?:: \S+ (SHA256:\S+))?")
SSH_BAD = re.compile(SSHD + r"(?:message repeated (\d+) times: \[ )?Failed \S+ for (invalid user )?(.*) from (\S+) port \d+")
NAMES = {  # vad angriparen hoppas att servern är, utifrån vilka namn som provas
    "databaser": "postgres mysql oracle redis mongo mongodb elastic elasticsearch mssql mariadb",
    "utvecklingsverktyg": "git gitlab jenkins docker deploy deployer ansible hadoop spark tomcat nginx www www-data dev developer runner",
    "kryptonoder": "sol solana solv validator eth ethereum node miner bitcoin btc",
    "småprylar och routrar": "pi ubnt support service tech cisco mikrotik camera dvr",
    "spelservrar": "steam minecraft csgo ark valheim factorio teamspeak ts3",
}
NAMES = {n: kind for kind, names in NAMES.items() for n in names.split()}


def count_name(name, exists, ip, n):
    """Räknar SSH-försöken per namn, adress och timme. Lösenorden syns aldrig i loggen."""
    # någon kan råka skriva sitt lösenord som namn, så bara sådant som ser ut som ett kontonamn sparas
    name = name if re.fullmatch(r"[a-z_][a-z0-9_.-]{0,31}", name) and (exists or not re.search(r"\d{3}", name)) else ""
    with lock:
        d = day().setdefault("ssh", {"namn": {}, "ip": {}, "timme": {}, "finns": []})
        for t, k, room in ((d["namn"], name, 500), (d["ip"], ip, 2000), (d["timme"], time.strftime("%H"), 24)):
            k = k if k in t or len(t) < room else ""
            t[k] = t.get(k, 0) + n
        if exists and name and name not in d["finns"]:
            d["finns"].append(name)


def ssh_analysis(d):
    """Vad för slags angrepp SSH-försöken ser ut att vara, i vanliga ord."""
    total = sum(d.get("namn", {}).values())
    if total < 20:
        return ""
    top = lambda t: max(((v, k) for k, v in t.items() if k), default=(0, ""))
    names, ips = d["namn"], d["ip"]
    n_names, n_ips = len([x for x in names if x]), len([x for x in ips if x])
    worst, name = top(names)
    if worst >= .7 * total:
        out = ["Nästan alla gissar på samma konto (%s)" % name]
    elif n_names >= 20 and total <= 4 * n_names:
        out = ["Många namn med få försök var: letar troligen efter konton med enkla lösenord"]
    elif n_names >= 3:
        out = ["Ordlista: ett antal namn provas om och om igen"]
    else:
        out = ["Inget tydligt mönster bland namnen"]
    common = sorted(((v, k) for k, v in names.items() if k and v >= 3), reverse=True)[:4]
    if common:
        out.append("Vanligast: " + ", ".join("%s %d" % (k, v) for v, k in common))
    kinds = collections.Counter()
    for k, v in names.items():
        kinds[NAMES.get(k, "")] += v
    v, kind = top(kinds)
    if v >= .2 * total:
        out.append("Siktar på " + kind)
    nets = collections.Counter()
    for ip, v in ips.items():
        nets[ip.rsplit(".", 1)[0] if "." in ip else ip_key(ip)] += v
    big, ip = top(ips)
    if n_ips == 1:
        out.append("Allt kommer från en adress (%s)" % ip)
    elif big >= .6 * total:
        out.append("%d adresser, men %d %% kommer från en (%s)" % (n_ips, 100 * big // total, ip))
    elif top(nets)[0] >= .6 * total:
        out.append("%d adresser, de flesta försöken från samma nät (%s.x)" % (n_ips, top(nets)[1]) if "." in top(nets)[1] else "%d adresser, de flesta försöken från samma nät" % n_ips)
    elif n_ips >= 20 and total <= 15 * n_ips:
        out.append("Utspritt på %d adresser med få försök var, troligen ett botnät" % n_ips)
    else:
        out.append("%d adresser utan tydlig huvudkälla" % n_ips)
    v, hour = top(d.get("timme", {}))
    if v >= .5 * total:
        out.append("Mest mellan kl %s och %02d" % (hour, (int(hour) + 1) % 24))
    own = [x for x in d.get("finns", []) if x != "root" and person(x)]
    if own:
        out.append("OBS: provar konton som finns på servern (%s)" % ", ".join(own[:3]))
    return "\nSSH-försöken: " + ". ".join(out) + "."


def person(name):
    try:
        return pwd.getpwnam(name).pw_uid >= 1000
    except KeyError:
        return False


def on_ssh(line):
    m = SSH_OK.match(line)
    if not m:
        m = SSH_BAD.match(line)
        if m:
            n, ip = min(int(m.group(1) or 1), 1000), norm_ip(m.group(4))
            count("SSH", ip, n)
            count_name(m.group(3), not m.group(2), ip, n)
        return
    how, user, ip, fp = m.group(1), m.group(2), norm_ip(m.group(3)), m.group(4)
    new_ip, new_key = not trusted(ip), bool(fp) and fp not in base.get("keys", {})
    if not (new_ip or new_key):
        return
    why = " och ".join([x for x, y in (("från en ny adress", new_ip), ("med en ny nyckel", new_key)) if y])
    with_ = "nyckel (%s)" % clean(base.get("keys", {}).get(fp, "okänd nyckel"), 60) if fp else "lösenord"
    alarm("ssh", "ssh|%s|%s|%s" % (user, ip_key(ip), fp or how), "Någon loggade in på servern",
          "Inloggning som %s %s. Använde %s." % (user, why, with_),
          "Var det inte du: starta om servern i räddningsläge hos din leverantör och byt nycklar och lösenord."
          + (" Knappen godkänner adressen men inte nyckeln." if new_ip and new_key else ""), ip, button=new_ip)


DOCKER = bool(shutil.which("docker"))
ANSI = re.compile(r"\x1b\[[0-9;]*m")
last_token = {}


def on_dockge(line):
    t = ANSI.sub("", docker_text(line))
    m = re.search(r".*\bIP=(\S+)", t, re.S)  # den sista: namnet före kan innehålla "IP="
    if not m or "[AUTH]" not in t.upper():
        return
    ip = norm_ip(m.group(1))
    if "ncorrect username" in t:  # först: raden innehåller namnet som någon provade, och det kan vara vad som helst
        count("Dockge", ip)
        return
    if "Login by token" in t:
        last_token[ip] = time.time()
        return
    if "Login by username" in t:
        last_token.pop(ip, None)
        return
    if "Successfully logged in" in t:
        if not trusted(ip):
            tok = time.time() - last_token.get(ip, 0) < 60
            alarm("dockge", "dockge|" + ip_key(ip), "Någon loggade in i Dockge",
                  "Inloggning från en ny adress" + (" utan lösenord, med en sparad inloggningsbiljett." if tok else " med lösenord."),
                  "Var det inte du: stoppa Dockge och byt dess lösenord och hemliga nyckel direkt.", ip, button=True)
    elif re.search(r"invalid signature|invalid token|jwt |invalid algorithm|unexpected token", t, re.I) and "for user" not in t:
        mine = trusted(ip)
        alarm("dockge_biljett", "biljett|" + ip_key(ip), "Ogiltig inloggningsbiljett i Dockge",
              "Någon försökte använda en biljett som inte är äkta.",
              "Kommer från din egen adress. Troligen en gammal inloggning i din webbläsare: logga in igen." if mine
              else "Försöket stoppades. Kommer det även ett larm om lyckad inloggning, stoppa Dockge direkt.", ip, high=not mine)
    elif re.search(r"too many failed|invalid token provided", t, re.I):
        count("Dockge", ip)


def on_hestia(line):
    m = re.match(r"\S+ \S+ (\S+) (\S+) (.*)", line)
    if not m:
        return
    user, ip = m.group(1), norm_ip(m.group(2))
    if "successfully logged in" in m.group(3):
        if not trusted(ip):
            alarm("hestia", "hestia|" + ip_key(ip), "Någon loggade in i Hestia",
                  "Inloggning som %s från en ny adress." % user,
                  "Var det inte du: byt lösenordet i Hestia och slå på tvåstegsinloggning.", ip, button=True)
    elif "failed" in m.group(3):
        count("Hestia", ip)


def on_proxy(line):
    m = re.match(r"(\S+):\d+ \[\S+\] .*? (\d{3}) \d+ .*?\"([^\"]*)", docker_text(line))
    if not m:
        return
    ip = norm_ip(m.group(1))
    if ip in home_ips():
        return
    alarm("2375", "2375", "Främling nådde Docker-porten 2375",
          "Någon utanför hemmet fick kontakt: %s (svar %s)." % (clean(m.group(3), 100), m.group(2)),
          "Porten ska bara gå att nå hemifrån. Stäng den i brandväggen. Har du fått en ny hemadress måste den ändras på servern.", ip)


def on_audit(line):
    if 'key="' + NAME in line and "type=SYSCALL" in line:
        g = lambda k: (re.search(r"\b%s=\"?([^\" ]+)" % k, line) or [None, "?"])[1]
        audit_recent.append((time.time(), g("exe"), g("auid")))


def who():
    """Vilket program som nyss skrev i en bevakad fil, enligt auditd."""
    seen = {e for t, e, _ in audit_recent if time.time() - t < 40}
    return " Ändrat med: %s." % ", ".join(sorted(seen)[:4]) if seen else ""


# ---------- containrar ----------
RISK_EXACT = {"/", "/root", "/etc", "/home", "/boot", "/dev", "/proc", "/sys", "/usr", "/var", "/run", "/var/run",
              "/var/lib", "/var/lib/docker", "/opt", "/opt/stacks", "/srv", "/mnt"}
RISK_UNDER = ("/root/", "/etc/", "/home/", "/boot/", "/var/spool/cron", "/usr/local/sbin", "/usr/lib/systemd", "/lib/systemd")


def risky_path(p):
    for q in {os.path.normpath(p), os.path.realpath(p)}:
        q = "/" + q.lstrip("/")
        if q in RISK_EXACT or q.startswith(RISK_UNDER) or re.search(r"(docker|containerd)[^/]*\.sock$", q):
            return True
    return False


def container_risks(c):
    h, risks = c.get("HostConfig") or {}, []
    if h.get("Privileged"):
        risks.append("har fulla rättigheter")
    if h.get("PidMode") == "host":
        risks.append("ser alla serverns program")
    if h.get("CapAdd"):
        risks.append("extra rättigheter: " + ",".join(sorted(h["CapAdd"])))
    if h.get("Devices"):
        risks.append("kommer åt enheter: " + ",".join(sorted(str(d.get("PathOnHost")) for d in h["Devices"])))
    for m in c.get("Mounts") or []:
        src = m.get("Source") or ""
        if m.get("Type") == "volume":
            try:
                src = (json.loads(run("docker", "volume", "inspect", m.get("Name", "")))[0].get("Options") or {}).get("device", "")
            except (ValueError, IndexError):
                src = ""
        if src and risky_path(src):
            risks.append("kommer åt " + src)
    return sorted(risks)


def describe(c):
    return {"image": c["Config"]["Image"], "risks": container_risks(c)}


def inspect(*ids):
    try:
        return json.loads(run("docker", "inspect", "--type", "container", *ids) or "[]")
    except ValueError:
        return []


def check_container(cid, name="", image=""):
    with lock:
        if cid in state["containers"]:
            return
        state["containers"].append(cid)
        state["containers"] = state["containers"][-1000:]
    advice = "Var det inte du: stoppa containern, och räkna med att servern är övertagen."
    got = inspect(cid)
    if not got:
        if image not in base["images"]:
            alarm("container", "container|" + image, "Kortlivad container med okänd avbild",
                  "%s (%s) startades och försvann innan den hann granskas." % (name, image), advice)
        else:
            alarm("container", "container-borta|" + image, "Container försvann direkt",
                  "%s (%s) försvann innan den hann granskas. Kan vara ett bygge." % (name, image), advice, high=False)
        return
    d, name = describe(got[0]), re.sub(r"^[0-9a-f]{12}_", "", got[0]["Name"].lstrip("/"))
    known = base["containers"].get(name)
    unknown = d["image"] not in base["images"]
    if (known and known["image"] == d["image"] and set(d["risks"]) <= set(known["risks"])) or not (unknown or d["risks"]):
        return
    why = (["okänd avbild"] if unknown else []) + d["risks"]
    alarm("container", "container|%s|%s" % (d["image"], ",".join(why)), "Ny container som kan vara farlig",
          "%s (%s): %s." % (name, d["image"], "; ".join(why)), advice)


def docker_events():
    since = None
    while True:
        cmd = ["docker", "events", "--format", "{{json .}}", "--filter", "type=container", "--filter", "event=create"]
        p = subprocess.Popen(cmd + (["--since", str(since)] if since else []), stdout=subprocess.PIPE, text=True)
        for line in p.stdout:
            try:
                e = json.loads(line)
                since = e["time"]
                a = e["Actor"]["Attributes"]
                check_container(e["Actor"]["ID"], a.get("name", ""), a.get("image", ""))
            except Exception as ex:
                log("Fel i containerhändelse", repr(ex))
        p.wait()
        time.sleep(5)


def sweep_containers():
    if not DOCKER:
        return
    for cid in run("docker", "ps", "-aq", "--no-trunc").split():
        check_container(cid)


# ---------- filer, användare, portar ----------
def homes():
    return {u.pw_name: u.pw_dir for u in pwd.getpwall() if u.pw_dir.startswith(("/root", "/home", "/var", "/opt", "/srv"))}


def expand(patterns):
    out = set()
    for p in patterns:
        for f in glob.glob(p, recursive=True):
            if os.path.islink(f) or os.path.isfile(f):
                out.add(f)
    return out


def file_groups():
    hs = set(homes().values())
    return {
        "nyckel": expand(h + "/.ssh/authorized_keys" + s for h in hs for s in ("", "2")),
        "sudo": expand(["/etc/sudoers", "/etc/sudoers.d/*"]),
        "schema": expand(["/etc/crontab", "/etc/anacrontab", "/etc/cron.*/*", "/etc/cron.*/.*", "/var/spool/cron/crontabs/*",
                          "/var/spool/cron/atjobs/*"]),
        "tjanst": expand(["/etc/systemd/system/**", "/usr/lib/systemd/system/**", "/usr/local/lib/systemd/system/**",
                          "/etc/systemd/user/**", "/etc/rc.local", "/etc/ld.so.preload"]
                         + [h + "/.config/systemd/user/**" for h in hs]),
        "brandvagg": expand(["/etc/iptables.rules", "/etc/nftables.conf", "/usr/local/hestia/data/firewall/*.conf", LOCKFILE]),
        "sshd": expand(["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*"]),
        "agent": expand(["/opt/%s/*" % NAME, "/etc/%s/*" % NAME, "/etc/audit/rules.d/*", "/etc/audit/auditd.conf"]),
    }


def digest(p):
    try:
        if os.path.islink(p):
            return "länk till " + os.readlink(p)
        st = os.stat(p)
        with open(p, "rb") as f:
            return "%s %o %d" % (hashlib.sha256(f.read(5_000_000)).hexdigest(), st.st_mode & 0o7777, st.st_uid)
    except OSError:
        return None


def from_package(path):
    """Sant om filen är exakt den som ett Ubuntu-paket installerade (automatiska uppdateringar)."""
    try:
        if os.path.islink(path):
            return False
        md5 = hashlib.md5(open(path, "rb").read()).hexdigest()
        alts = {path, path.replace("/usr/lib/", "/lib/", 1)}
        for p in alts:
            beats["system"] = time.time()  # en stor uppdatering tar minuter och är inget stopp
            owner = run("dpkg", "-S", p).split(": ")[0].split(",")[0].strip()
            if not owner:
                continue
            lst = run("dpkg-query", "--control-show", owner, "md5sums")
            if any(l == "%s  %s" % (md5, q.lstrip("/")) for l in lst.splitlines() for q in alts):
                return True
            if any(l.split()[:2] == [p, md5] for l in run("dpkg-query", "-W", "-f=${Conffiles}", owner).splitlines()):
                return True
    except OSError:
        pass
    return False


def users():
    out = {}
    try:
        shadow = {l.split(":")[0]: hashlib.sha256(l.split(":")[1].encode()).hexdigest()[:16] for l in open("/etc/shadow") if ":" in l}
        for l in open("/etc/passwd"):
            p = l.strip().split(":")
            if len(p) > 6:
                out["användaren " + p[0]] = "%s|%s|%s|%s" % (p[2], p[5], p[6], shadow.get(p[0], ""))
        for l in open("/etc/group"):
            p = l.strip().split(":")
            if len(p) > 3 and (p[0] in ("sudo", "docker", "adm", "root", "admin", "wheel", "lxd", "shadow", "disk") or p[2] == "0"):
                out["gruppen " + p[0]] = p[3]
    except OSError as e:
        log("Kan inte läsa användare", type(e).__name__)
        return None
    return out


def firewall():
    out = {}
    for t in ("iptables", "ip6tables"):
        rules = [l for l in run(t, "-w", "5", "-S").splitlines()
                 if re.match(r"-P |-A (INPUT|OUTPUT|DOCKER-USER|hestia)\b", l)]
        if not rules:
            return None
        out[t] = "\n".join(rules)
    return out


def ports():
    out = {}
    for l in run("ss", "-tulpnH").splitlines():
        f = l.split()
        if len(f) < 5:
            continue
        addr, _, port = f[4].rpartition(":")
        addr = norm_ip(addr)
        if addr not in ("0.0.0.0", "*", "::", ""):
            try:
                if not ipaddress.ip_address(addr).is_global:
                    continue
            except ValueError:
                continue
        proc = (re.search(r'\(\("([^"]+)"', l) or [0, "okänt program"])[1]
        if proc == "vsftpd" and 12000 <= int(port) <= 12100:  # tillfälliga portar vid filöverföring
            continue
        out["%s/%s" % (port, f[0])] = proc
    return out or None


def authorized():
    out = {}
    for f in file_groups()["nyckel"]:
        for l in run("ssh-keygen", "-lf", f).splitlines():
            p = l.split()
            if len(p) > 1 and p[1].startswith("SHA256:"):
                out[p[1]] = " ".join(x for x in p[2:] if not re.fullmatch(r"\([A-Z0-9-]+\)", x)) or "utan namn"
    return out


ADVICE = {
    "nyckel": ("Inloggningsnycklar ändrades", "Var det inte du: ta bort nyckeln direkt. Den ger åtkomst till servern."),
    "sudo": ("Behörigheter ändrades", "Var det inte du: någon har redan full åtkomst till servern."),
    "schema": ("Schemalagt jobb ändrades", "Kan vara en uppdatering. Känner du inte igen det: öppna filen och kontrollera."),
    "tjanst": ("Tjänst ändrades", "Kan vara en installation. Känner du inte igen den: stäng av tjänsten och kontrollera."),
    "brandvagg": ("Brandväggen ändrades", "Var det inte du: kontrollera brandväggen i Hestia."),
    "sshd": ("SSH-inställningar ändrades", "Var det inte du: någon kan ha öppnat en egen väg in."),
    "agent": ("Övervakningen ändrades", "Var det inte du: lita inte på servern. Kontrollera den direkt."),
}


def snapshot():
    files = {g: {p: d for p in ps for d in [digest(p)] if d} for g, ps in file_groups().items()}
    return {"files": files, "users": users(), "firewall": firewall(), "ports": ports()}


def diff(old, new):
    return ([("ny", k) for k in new if k not in old] + [("borttagen", k) for k in old if k not in new]
            + [("ändrad", k) for k in new if k in old and old[k] != new[k]])


def note(text):
    with lock:
        day().setdefault("changes", []).append(clean(text, 200))


held = {}


def steady(name, value):
    """Portar och brandvägg ska se likadana ut två gånger i rad innan de jämförs."""
    same = held.get(name) == value
    held[name] = value
    return value is not None and same


def read_approval():
    """--godkann skriver i filen medan övervakningen kör. Filen gäller därför före det som ligger i minnet."""
    saved = load(DATA + "/baseline.json", None) or base
    base["approved"] = saved.get("approved")
    base["ports_nya"] = list(saved.get("ports_nya") or [])


def compare(new):
    changed = False
    for g, files in new["files"].items():
        ch = diff(base["files"].get(g, {}), files)
        if g in ("tjanst", "schema"):
            upd = [(w, p) for w, p in ch if w != "borttagen" and from_package(p)]
            if upd:
                note("Paketuppdatering ändrade %d filer" % len(upd))
            ch = [c for c in ch if c not in upd]
            changed |= bool(upd)
        if ch:
            changed = True
            title, adv = ADVICE[g]
            text = "; ".join("%s: %s" % c for c in ch[:6]) + (" och %d till" % (len(ch) - 6) if len(ch) > 6 else "")
            note(title + ": " + text)
            alarm(g, g + "|" + ",".join(p for _, p in ch), title, text + "." + who(), adv)
        base["files"][g] = files
    if new["users"] is not None:
        ch = diff(base["users"] or {}, new["users"])
        if ch:
            changed = True
            text = "; ".join("%s: %s" % c for c in ch[:6])
            note("Användare: " + text)
            alarm("anvandare", "anv|" + text, "Användare ändrades", text + "." + who(),
                  "Var det inte du: någon har redan full åtkomst till servern.")
            base["users"] = new["users"]
    if steady("firewall", new["firewall"]) and new["firewall"] != base["firewall"]:
        base["firewall"] = base["firewall"] or {}
        changed = True
        lines = lambda x: {("6 " if "6" in t else "4 ") + l for t in x for l in x[t].splitlines()}
        a, b = lines(base["firewall"]), lines(new["firewall"])
        text = "; ".join(["ny regel " + x[2:] for x in sorted(b - a)][:3] + ["borttagen regel " + x[2:] for x in sorted(a - b)][:3]) or "ordningen ändrad"
        note("Brandvägg: " + text)
        alarm("brandvagg", "fw|" + text, *(ADVICE["brandvagg"][0], text + "." + who(), ADVICE["brandvagg"][1]))
        base["firewall"] = new["firewall"]
    read_approval()
    if steady("ports", new["ports"]):
        base["ports"] = base["ports"] or {}
        # Portar som dykt upp efter det normala läget glöms när de stängs, så att de larmar nästa gång.
        closed = [p for p in base["ports_nya"] if p not in new["ports"]]
        if closed:
            changed = True
            base["ports_nya"] = [p for p in base["ports_nya"] if p not in closed]
            for p in closed:
                base["ports"].pop(p, None)
        fresh = [p for p in new["ports"] if p not in base["ports"]]
        if fresh:
            changed = True
            text = ", ".join("%s (%s)" % (p, new["ports"][p]) for p in fresh)
            note("Ny port: " + text)
            alarm("port", "port|" + text, "Ny port är öppen utåt", "Port " + text + " tar emot trafik utifrån.",
                  "Känner du inte igen programmet: stoppa det och kontrollera servern.")
            base["ports"].update({p: new["ports"][p] for p in fresh})
            base["ports_nya"] += fresh
    if changed:
        save(DATA + "/baseline.json", base)


def make_baseline():
    s = snapshot()
    ids = run("docker", "ps", "-aq", "--no-trunc").split() if DOCKER else []
    cs = {c["Name"].lstrip("/"): describe(c) for c in inspect(*ids)} if ids else {}
    s.update(containers=cs, images=sorted({c["image"] for c in cs.values()}), keys=authorized(), approved=None)
    state["containers"] = ids
    return s


def watch_system():
    n = 0
    while True:
        try:
            compare(snapshot())
            if n % 4 == 0:
                sweep_containers()
            if n % 4 == 2 and os.path.exists(AUDITRULES) and run("systemctl", "is-active", "auditd").strip() not in ("active", ""):
                alarm("agent", "auditd", "En del av övervakningen är stoppad", "Ändringsloggen (auditd) körs inte.",
                      "Var det inte du: kontrollera servern direkt.")
            beats["system"] = time.time()
        except Exception as e:
            log("Fel i systemkontrollen", repr(e))
        n += 1
        time.sleep(15)


# ---------- dygn ----------
def day():
    return state["day"]


def tx_bytes():
    dev = next((l.split()[4] for l in run("ip", "-o", "route", "show", "default").splitlines()), "eth0")
    with open("/sys/class/net/%s/statistics/tx_bytes" % dev) as f:
        return int(f.read())


def metrics():
    prev, last_tx, high = None, None, 0
    while True:
        try:
            v = list(map(int, open("/proc/stat").readline().split()[1:9]))
            total, idle = sum(v), v[3] + v[4]
            tx = tx_bytes()
            with lock:
                if prev and total > prev[0]:
                    cpu = 100 * (1 - (idle - prev[1]) / (total - prev[0]))
                    high = high + 1 if cpu > 85 else 0
                    if high == 10:
                        day()["cpu_min"] = day().get("cpu_min", 0) + 10
                        top = run("ps", "-eo", "comm", "--sort=-pcpu", "--no-headers").split("\n")[0]
                        day().setdefault("cpu_top", []).append(clean(top, 40))
                    elif high > 10:
                        day()["cpu_min"] = day().get("cpu_min", 0) + 1
                if last_tx is not None:
                    day()["tx"] = day().get("tx", 0) + (tx - last_tx if tx >= last_tx else tx)
                prev, last_tx = (total, idle), tx
            summary_if_due()
            save_state()  # även på servrar där ingen loggfil följs
            beats["metrics"] = time.time()
        except Exception as e:
            log("Fel i mätningen", repr(e))
        time.sleep(60)


def blocked_2375():
    return sum(int(l.split()[0]) for l in run("iptables", "-w", "5", "-nvxL", "DOCKER-USER").splitlines()
               if "port2375-lock" in l and l.split()[0].isdigit())


def summary_text(d, hist):
    f, ips = d.get("fails", {}), d.get("fail_ips", {})
    out = ["Misslyckade inloggningar: " + (", ".join("%s %d" % x for x in sorted(f.items())) or "inga")]
    if ips:
        out[0] += " från %d adress%s" % (len(ips), "er" if len(ips) > 1 else "")
    if d.get("cpu_min"):
        out.append("Hög belastning i %d minuter (%s)" % (d["cpu_min"], ", ".join(sorted(set(d.get("cpu_top", []))))))
    gb, mean = d.get("tx", 0) / 1e9, sum(hist) / len(hist) / 1e9 if hist else 0
    odd = len(hist) >= 3 and gb > 1 and gb > 3 * mean
    out.append("%sUtgående trafik: %.1f GB (brukar vara %.1f)" % ("OVANLIGT MYCKET. " if odd else "", gb, mean) if hist
               else "Utgående trafik: %.1f GB" % gb)
    if d.get("blocked"):
        out.append("Stoppade försök mot port 2375: %d" % d["blocked"])
    ch = d.get("changes", [])
    out.append("Ändringar: %d" % len(ch) if ch else "Inga ändringar")
    if d.get("gap"):
        out.append("Övervakningen var av i %d minuter" % (d["gap"] // 60))
    return ". ".join(out) + "." + ssh_analysis(d.get("ssh", {}))


def summary_if_due(force=False):
    now = datetime.datetime.now()
    today = now.strftime("%Y-%m-%d")
    with lock:
        d = day()
        if not d.get("date"):
            d["date"] = today
        if not force and (d["date"] == today or now.hour < 8):
            return
        b = blocked_2375()
        d["blocked"] = b - state.get("blocked", 0) if b >= state.get("blocked", 0) else b
        text = summary_text(d, state["history"])
        state["blocked"] = b
        state["history"] = (state["history"] + [d.get("tx", 0)])[-14:]
        state["day"] = {"date": today}
    outbox.put(dict(typ="sammanfattning", allvar="lag", titel="Servern senaste dygnet", vad=text, tid=time.time(),
                    adress="", rad="", knapp=False))


# ---------- "Det var jag" ----------
def approve(nr):
    """Godkänner adressen i ett larm. Adressen kan aldrig väljas av den som frågar."""
    with lock:
        p = state["pending"].pop(str(nr), None)
        if not p or p["till"] < time.time():
            return None
        state["approved"][ip_key(p["ip"])] = time.time() + 30 * DAY
        save_state()
    return p["ip"]


def approved_now():
    with lock:
        state["approved"] = {k: v for k, v in state["approved"].items() if v > time.time()}
        return dict(state["approved"])


# ---------- uppdatering ----------
def update_status():
    u = load(UPDATE, {})
    old = time.time() - u.get("start", 0) > 600
    return {"pagar": bool(u.get("start")) and not old, "fel": u.get("fel") or ("avbruten" if u.get("start") and old else "")}


def start_update():
    """Kör install.sh --update utanför den här tjänsten, eftersom den startar om tjänsten."""
    with lock:
        if update_status()["pagar"]:
            return
        save(UPDATE, {"start": time.time()})
    try:
        r = subprocess.run(["systemd-run", "--quiet", "--collect", "--unit=%s-update" % NAME, "--property=RuntimeMaxSec=540",
                            "/bin/bash", INSTALLER, "--update"], capture_output=True, text=True, errors="replace", timeout=20)
        bad = r.stderr.strip() or "felkod %d" % r.returncode if r.returncode else ""
    except (subprocess.TimeoutExpired, OSError) as e:
        bad = repr(e)
    if bad:
        log("Uppdateringen kunde inte startas:", clean(bad, 300))
        save(UPDATE, {"fel": "starta"})


def own_file(p):
    """Programmets egna filer, även under det gamla namnet."""
    return (p.startswith(("/opt/%s/" % NAME, "/etc/%s/" % NAME, "/opt/vakt/", "/etc/vakt/"))
            or os.path.basename(p) in (NAME + ".service", NAME + ".rules", "vakt.service", "vakt.rules"))


def updated():
    """Körs av install.sh medan övervakningen är stoppad: de nya egna filerna blir det normala, inget annat."""
    state.update(stopped=0, updated=VERSION)
    save_state()
    if base:
        files = base["files"]
        if "vakt" in files:
            files["agent"] = files.pop("vakt")
        now = file_groups()
        for g in files:
            files[g] = {p: d for p, d in files[g].items() if not own_file(p)}
            files[g].update({p: digest(p) for p in now.get(g, ()) if own_file(p)})
        save(DATA + "/baseline.json", base)


class Handler(http.server.BaseHTTPRequestHandler):
    """Svarar bara NetMaster. Här finns bara ett avtryck av nyckeln, så den kan inte läsas ut från servern."""
    timeout = 10

    def allowed(self):
        want = load(CONF, {}).get("nyckel_sha256", "")
        got = self.headers.get("Authorization", "").removeprefix("Bearer ")
        ok = len(want) == 64 and hmac.compare_digest(hashlib.sha256(got.encode()).hexdigest(), want)
        if not ok:
            self.reply(403, {"fel": "okänd nyckel"})
        return ok

    def asked(self):
        """Vad som efterfrågas. /vakt/ är det gamla namnet och finns kvar för webbservrar som är inställda på det."""
        m = re.fullmatch(r"/(?:server-guard|vakt)/(\w+)", urllib.parse.urlparse(self.path).path)
        return m.group(1) if m else ""

    def reply(self, code, obj):
        b = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if not self.allowed():
            return
        u = urllib.parse.urlparse(self.path)
        if self.asked() != "hamta":
            return self.reply(404, {})
        try:
            after = int(urllib.parse.parse_qs(u.query)["efter"][0])
        except (KeyError, ValueError):
            return self.reply(400, {})
        end = time.time() + 25
        with new_alarm:
            if 0 < after <= state["nr"]:
                state["larm"] = [a for a in state["larm"] if a["id"] > after]
            while not (out := state["larm"][:20]) and healthy() and time.time() < end:
                new_alarm.wait(5)
        self.reply(200, {"ok": healthy(), "larm": out, "nr": state["nr"], "godkanda": approved_now(),
                         "version": VERSION, "uppdatering": update_status()})

    def do_POST(self):
        if not self.allowed():
            return
        try:
            n = int(self.headers.get("Content-Length", 0))
            d = json.loads(self.rfile.read(n)) if 0 < n < 500 else {}
        except ValueError:
            d = {}
        if self.asked() == "godkann":
            ip = approve(d.get("id"))
            if not ip:
                return self.reply(410, {"fel": "redan godkänd eller för gammal"})
            until = time.strftime("%Y-%m-%d", time.localtime(time.time() + 30 * DAY))
            outbox.put(dict(typ="godkand", allvar="lag", titel="Adressen är godkänd", vad="Inga fler larm för adressen till %s." % until,
                            tid=time.time(), adress=ip, rad="", knapp=False))
            return self.reply(200, {})
        if self.asked() == "uppdatera":  # tar inte emot något: vad som installeras bestäms bara av install.sh
            start_update()
            return self.reply(200, {})
        if self.asked() == "ta_bort":
            with lock:
                state["approved"].pop(str(d.get("adress")), None)
                save_state()
            return self.reply(200, {})
        self.reply(404, {})

    def log_message(self, *a):
        pass


# ---------- start ----------
def healthy():
    return beats and all(time.time() - t < 240 for t in beats.values())


def sd(msg):
    a = os.environ.get("NOTIFY_SOCKET")
    if a:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(msg.encode(), "\0" + a[1:] if a[0] == "@" else a)


def main():
    global base
    if not base:
        base = make_baseline()
        save(DATA + "/baseline.json", base)
        log("Nuläget sparat, inte godkänt än")
    gap = time.time() - state.get("alive", time.time())
    if gap > 180:
        day()["gap"] = day().get("gap", 0) + gap
    if state.pop("updated", None):
        outbox.put(dict(typ="uppdaterad", allvar="lag", titel="Övervakningen är uppdaterad", vad="Version %s är igång på servern." % VERSION,
                        tid=time.time(), adress="", rad="Var det inte du: någon kan vara inne på servern. Kontrollera den direkt.", knapp=False))
    if state["stopped"]:
        t, state["stopped"] = state["stopped"], 0
        alarm("agent", "stoppad", "Övervakningen har varit stoppad", "Den stoppades %s och är igång igen." % time.strftime("%H:%M:%S", time.localtime(t)),
              "Var det inte du eller en omstart: någon kan vara inne på servern. Kontrollera den direkt.")
    threads = [
        (sender,), (watch_system,), (metrics,),
        (tail, "ssh", lambda: AUTHLOG, on_ssh) if os.path.exists(AUTHLOG) else (ssh_journal,),
        (http.server.ThreadingHTTPServer(("127.0.0.1", cfg.get("port", 8799)), Handler).serve_forever,),
    ]
    if os.path.exists(AUDITRULES):
        threads.append((tail, "auditd", lambda: AUDITLOG, on_audit))
    if os.path.isdir(os.path.dirname(HESTIALOG)):
        threads.append((tail, "hestia", lambda: HESTIALOG, on_hestia))
    if DOCKER:
        threads += [(docker_events,),
                    (tail, "dockge", docker_log(cfg.get("dockge", "dockge")), on_dockge),
                    (tail, "2375", docker_log(cfg.get("docker_proxy", "docker-socket-proxy")), on_proxy)]
    ts = [threading.Thread(target=t[0], args=t[1:], daemon=True) for t in threads]
    for t in ts:
        t.start()
    sd("READY=1")
    log("Övervakningen är igång")
    while all(t.is_alive() for t in ts):
        if healthy():
            sd("WATCHDOG=1")
        state["alive"] = time.time()
        time.sleep(20)
    log("En del av övervakningen dog, startar om")
    sys.exit(1)


def stopped():
    """Körs av systemd när övervakningen stoppats, även om den dödats. NetMaster märker det också själv."""
    state["stopped"] = time.time()
    save_state()


if __name__ == "__main__":
    arg = sys.argv[1] if len(sys.argv) > 1 else ""
    if arg == "--stoppad":
        stopped()
    elif arg == "--uppdaterad":
        updated()
    elif arg == "--nulage":
        print(json.dumps({k: base.get(k) for k in ("approved", "keys", "ports", "containers", "images")}, indent=1, ensure_ascii=False))
    elif arg == "--godkann":
        base["approved"] = time.strftime("%Y-%m-%d %H:%M")
        base["ports_nya"] = []
        save(DATA + "/baseline.json", base)
        print("Nuläget är godkänt.")
    elif not arg:
        main()
    else:
        sys.exit(__doc__)
