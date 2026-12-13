"""Layer 2 access on Linux with plain packet sockets: ARP scans, passive listening and DHCP probes.

Same interface as l2.L2 (Windows, scapy + Npcap), but without scapy, which saves a lot of memory on a small computer.
The kernel drops everything except ARP and DHCP replies before it reaches Python, so listening costs next to nothing.
Needs the NET_RAW capability (root, or an app/container that was given it).
"""
from __future__ import annotations

import ctypes
import ipaddress
import logging
import random
import socket
import struct
import threading
import time

from .probes import default_route, local_ip_for

log = logging.getLogger("netmaster.l2")

ETH_P_ALL, ETH_ARP, ETH_IP = 0x0003, 0x0806, 0x0800
PACKET_OUTGOING = 4
SO_ATTACH_FILTER = 26
BROADCAST = b"\xff" * 6
DHCP_TYPES = {1: "discover", 2: "offer", 3: "request", 5: "ack", 6: "nak"}

# Classic BPF: "arp or (udp and src port 67)". (code, jump if true, jump if false, value)
_FILTER = [
    (0x28, 0, 0, 12),             # 0  load the EtherType
    (0x15, 8, 0, ETH_ARP),        # 1  ARP -> accept (10)
    (0x15, 0, 8, ETH_IP),         # 2  not IPv4 -> drop (11)
    (0x30, 0, 0, 23),             # 3  load the IP protocol
    (0x15, 0, 6, 17),             # 4  not UDP -> drop
    (0x28, 0, 0, 20),             # 5  load flags and fragment offset
    (0x45, 4, 0, 0x1FFF),         # 6  a later fragment -> drop
    (0xB1, 0, 0, 14),             # 7  X = length of the IP header
    (0x48, 0, 0, 14),             # 8  load the source port
    (0x15, 0, 1, 67),             # 9  not 67 -> drop
    (0x06, 0, 0, 0xFFFF),         # 10 accept
    (0x06, 0, 0, 0),              # 11 drop
]


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def _raw(mac: str) -> bytes:
    return bytes.fromhex(mac.replace(":", "").replace("-", ""))


def _attach_filter(sock: socket.socket) -> None:
    prog = b"".join(struct.pack("HBBI", *op) for op in _FILTER)
    buf = ctypes.create_string_buffer(prog, len(prog))
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, struct.pack("HP", len(_FILTER), ctypes.addressof(buf)))


def arp_request(src_mac: str, src_ip: str, ip: str) -> bytes:
    return (BROADCAST + _raw(src_mac) + struct.pack("!H", ETH_ARP)
            + struct.pack("!HHBBH", 1, ETH_IP, 6, 4, 1) + _raw(src_mac) + socket.inet_aton(src_ip)
            + b"\0" * 6 + socket.inet_aton(ip)).ljust(60, b"\0")


def parse_arp(d: bytes) -> tuple[int, str, str] | None:
    """(operation, sender ip, sender mac) of an Ethernet frame with ARP, otherwise None."""
    if len(d) < 42 or d[12:14] != b"\x08\x06" or d[14:20] != b"\x00\x01\x08\x00\x06\x04":
        return None
    return int.from_bytes(d[20:22], "big"), socket.inet_ntoa(d[28:32]), _mac(d[22:28])


def _checksum(b: bytes) -> int:
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    return ~(s + (s >> 16)) & 0xFFFF


def dhcp_discover(src_mac: str, client: bytes, xid: int) -> bytes:
    bootp = (struct.pack("!BBBBIHH", 1, 1, 6, 0, xid, 0, 0x8000) + b"\0" * 16 + client.ljust(16, b"\0") + b"\0" * 192
             + b"\x63\x82\x53\x63" + b"\x35\x01\x01" + b"\x37\x03\x01\x03\x06" + b"\xff").ljust(300, b"\0")
    udp = struct.pack("!HHHH", 68, 67, 8 + len(bootp), 0) + bootp
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), random.randint(0, 65535), 0, 64, 17, 0, b"\0" * 4, b"\xff" * 4)
    head = head[:10] + struct.pack("!H", _checksum(head)) + head[12:]
    return BROADCAST + _raw(src_mac) + struct.pack("!H", ETH_IP) + head + udp


def parse_dhcp(d: bytes) -> dict | None:
    """A DHCP message in an Ethernet frame, in the same form as l2.parse_dhcp, plus "xid"."""
    if len(d) < 34 or d[12:14] != b"\x08\x00" or d[23] != 17:
        return None
    b = d[14 + (d[14] & 15) * 4 + 8:]
    if len(b) < 240 or b[236:240] != b"\x63\x82\x53\x63":
        return None
    opts, i = {}, 240
    while i < len(b) and b[i] != 255:
        if b[i] == 0:
            i += 1
            continue
        if i + 1 >= len(b):
            break
        opts[b[i]] = b[i + 2:i + 2 + b[i + 1]]
        i += 2 + b[i + 1]

    def ip(code):
        v = opts.get(code, b"")[:4]
        return socket.inet_ntoa(v) if len(v) == 4 else None
    kind = opts.get(53, b"\0")[:1]
    src = socket.inet_ntoa(d[26:30])
    return {"server_id": ip(54) or src, "src_ip": src, "src_mac": _mac(d[6:12]),
            "type": DHCP_TYPES.get(kind[0] if kind else 0, str(kind[0] if kind else None)),
            "offered": socket.inet_ntoa(b[16:20]), "router": ip(3), "dns": ip(6), "xid": int.from_bytes(b[4:8], "big")}


class L2Linux:
    def __init__(self) -> None:
        self.available = False
        self.reason: str | None = None
        self.iface: str | None = None
        self.iface_name: str | None = None
        self.mac: str | None = None
        self.local_ip: str | None = None
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None

    def _open(self) -> socket.socket:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)  # protocol 0: nothing arrives before the filter is set
        try:
            _attach_filter(s)
            s.bind((self.iface, ETH_P_ALL))
        except BaseException:
            s.close()
            raise
        return s

    def init(self, gateway: str | None) -> None:
        """Blocking. Finds the network adapter and checks that we may use packet sockets on it."""
        try:
            self.iface = self.iface_name = (default_route() or (None, None))[1]
            if not self.iface:
                self.reason = "No network adapter with a default route"
                return
            with open(f"/sys/class/net/{self.iface}/address") as f:
                self.mac = f.read().strip().lower()
            self.local_ip = local_ip_for(gateway or "1.1.1.1")
            self._open().close()
            self.available = True
            log.info("Packet socket active on %s (%s)", self.iface, self.mac)
        except PermissionError:
            self.reason = "No permission for packet sockets (NET_RAW)"
            log.warning(self.reason)
        except OSError as e:
            self.reason = f"Could not open the network adapter: {e}"
            log.warning(self.reason)

    @staticmethod
    def _receive(s: socket.socket, until: float):
        while (left := until - time.monotonic()) > 0:
            s.settimeout(left)
            try:
                data, addr = s.recvfrom(2048)
            except TimeoutError:
                return
            if addr[2] != PACKET_OUTGOING:
                yield data

    # --- active probes (blocking, run in threads) ---
    def arping(self, cidr: str, timeout: float = 3.0) -> list[tuple[str, str]]:
        net = ipaddress.ip_network(cidr, strict=False)
        me, found = self.local_ip or "0.0.0.0", {}
        hosts = [str(h) for h in net.hosts() if str(h) != me]
        with self._lock, self._open() as s:
            for n in range(0, len(hosts), 32):  # in small groups, so cheap switches and the receive buffer keep up
                for h in hosts[n:n + 32]:
                    s.send(arp_request(self.mac, me, h))
                last = n + 32 >= len(hosts)
                for d in self._receive(s, time.monotonic() + (timeout if last else 0.05)):
                    a = parse_arp(d)
                    if a and a[0] == 2 and ipaddress.ip_address(a[1]) in net:
                        found[(a[1], a[2])] = None
        return list(found)

    def dhcp_probe(self, timeout: float = 5.0) -> list[dict]:
        """Sends a DHCPDISCOVER with a made-up client MAC and collects all offers. No address is leased."""
        fake = bytes([0x02] + [random.randint(0, 255) for _ in range(5)])
        xid = random.randint(1, 0xFFFFFFFF)
        out = []
        with self._lock, self._open() as s:
            s.send(dhcp_discover(self.mac, fake, xid))
            for d in self._receive(s, time.monotonic() + timeout):
                p = parse_dhcp(d)
                if p and p.pop("xid") == xid:
                    out.append(p)
        return out

    # --- passive listening ---
    def start_sniffer(self, on_arp, on_dhcp) -> None:
        """on_arp(ip, mac) for every ARP reply, on_dhcp(message) for every DHCP reply. Called from a thread."""
        s = self._sock = self._open()

        def loop():
            while self._sock is s:
                try:
                    d, addr = s.recvfrom(2048)
                except OSError:
                    if self._sock is not s:
                        return
                    time.sleep(1)  # the adapter went down for a moment
                    continue
                if addr[2] == PACKET_OUTGOING:
                    continue
                try:
                    if a := parse_arp(d):
                        if a[0] == 2:
                            on_arp(a[1], a[2])
                    elif p := parse_dhcp(d):
                        p.pop("xid")
                        on_dhcp(p)
                except Exception:
                    log.debug("Could not parse packet", exc_info=True)
        threading.Thread(target=loop, daemon=True, name="l2-listen").start()

    def stop(self) -> None:
        s, self._sock = self._sock, None
        if s:
            s.close()
