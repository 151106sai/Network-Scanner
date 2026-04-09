#!/usr/bin/env python3
"""
net_watch.py — Local network OSINT monitor
Requires: scapy, rich
Run as root: sudo python3 net_watch.py -i eth0
"""

import argparse
import socket
import threading
import time
from collections import defaultdict
from datetime import datetime

from scapy.all import sniff, IP, TCP, UDP, conf
from rich.console import Console
from rich.table import Table
from rich.live import Live
from rich.text import Text

# ── Config ─────────────────────────────────────────────────────────────────────
REFRESH_HZ   = 2          # dashboard refresh rate (seconds)
DNS_CACHE_TTL = 300       # seconds before re-resolving a hostname
YOUR_GATEWAY  = ""        # set to your router IP to exclude it, e.g. "192.168.1.1"
# ───────────────────────────────────────────────────────────────────────────────

console = Console()

# Thread-safe data stores
lock        = threading.Lock()
dns_cache   = {}          # ip → (hostname, timestamp)
flow_table  = defaultdict(lambda: {
    "hostname":  "",
    "port":      0,
    "proto":     "",
    "upload":    0,    # bytes sent FROM this device TO dest
    "download":  0,    # bytes sent TO this device FROM dest
    "last_seen": None,
})


def resolve_hostname(ip: str) -> str:
    """Reverse-DNS lookup with a simple TTL cache."""
    now = time.time()
    if ip in dns_cache:
        hostname, ts = dns_cache[ip]
        if now - ts < DNS_CACHE_TTL:
            return hostname

    try:
        hostname = socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror):
        hostname = ip   # fallback: just show the raw IP

    dns_cache[ip] = (hostname, now)
    return hostname


def direction_label(src_ip: str, dst_ip: str, local_prefix: str) -> str:
    """
    Returns:
      'upload'   — local device sending data outbound
      'download' — remote server sending data to local device
      'internal' — both on the same LAN
    """
    src_local = src_ip.startswith(local_prefix)
    dst_local = dst_ip.startswith(local_prefix)

    if src_local and not dst_local:
        return "upload"
    elif dst_local and not src_local:
        return "download"
    else:
        return "internal"


def packet_callback(pkt, local_prefix: str):
    """Called for every captured packet."""
    if not pkt.haslayer(IP):
        return

    src = pkt[IP].src
    dst = pkt[IP].dst
    size = len(pkt)

    # Skip gateway traffic if configured
    if YOUR_GATEWAY and (src == YOUR_GATEWAY or dst == YOUR_GATEWAY):
        return

    # Determine protocol and port
    if pkt.haslayer(TCP):
        proto = "TCP"
        port  = pkt[TCP].dport if src.startswith(local_prefix) else pkt[TCP].sport
    elif pkt.haslayer(UDP):
        proto = "UDP"
        port  = pkt[UDP].dport if src.startswith(local_prefix) else pkt[UDP].sport
    else:
        proto = "OTHER"
        port  = 0

    direction = direction_label(src, dst, local_prefix)
    if direction == "internal":
        return   # skip purely local LAN chatter

    # Build a flow key: always (local_device, remote_ip)
    if direction == "upload":
        local_dev, remote_ip = src, dst
    else:
        local_dev, remote_ip = dst, src

    flow_key = (local_dev, remote_ip, port)

    with lock:
        entry = flow_table[flow_key]
        if not entry["hostname"]:
            # Resolve lazily in a background thread to avoid blocking sniff loop
            threading.Thread(
                target=lambda: _resolve_and_store(flow_key, remote_ip),
                daemon=True
            ).start()

        if direction == "upload":
            entry["upload"] += size
        else:
            entry["download"] += size

        entry["port"]      = port
        entry["proto"]     = proto
        entry["last_seen"] = datetime.now().strftime("%H:%M:%S")


def _resolve_and_store(flow_key, remote_ip):
    hostname = resolve_hostname(remote_ip)
    with lock:
        flow_table[flow_key]["hostname"] = hostname


def human_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def classify_port(port: int) -> str:
    mapping = {
        80:   "HTTP",
        443:  "HTTPS",
        53:   "DNS",
        22:   "SSH",
        25:   "SMTP",
        587:  "SMTP",
        465:  "SMTPS",
        993:  "IMAPS",
        143:  "IMAP",
        110:  "POP3",
        995:  "POP3S",
        8080: "HTTP-alt",
        1935: "RTMP/stream",
        3478: "STUN/WebRTC",
        5228: "Google Push",
    }
    return mapping.get(port, str(port))


def build_table() -> Table:
    table = Table(
        title="[bold]Network Monitor[/bold] — press Ctrl+C to stop",
        show_header=True,
        header_style="bold",
        border_style="dim",
        expand=True,
    )

    table.add_column("Device",    style="cyan",   no_wrap=True, min_width=14)
    table.add_column("Dest Host", style="white",  no_wrap=False, min_width=24)
    table.add_column("Service",   style="yellow", no_wrap=True, min_width=10)
    table.add_column("Proto",     style="dim",    no_wrap=True, width=6)
    table.add_column("↑ Upload",  style="green",  no_wrap=True, min_width=10, justify="right")
    table.add_column("↓ Download",style="blue",   no_wrap=True, min_width=10, justify="right")
    table.add_column("Direction", no_wrap=True,   min_width=10)
    table.add_column("Last seen", style="dim",    no_wrap=True, min_width=8)

    with lock:
        rows = list(flow_table.items())

    # Sort by total bytes descending
    rows.sort(key=lambda r: r[1]["upload"] + r[1]["download"], reverse=True)

    for (local_dev, remote_ip, port), entry in rows[:40]:   # cap at 40 rows
        hostname  = entry["hostname"] or remote_ip
        upload    = entry["upload"]
        download  = entry["download"]
        last_seen = entry["last_seen"] or "—"
        proto     = entry["proto"]
        service   = classify_port(port)

        # Direction indicator
        if upload > 0 and download > 0:
            direction_txt = Text("↑↓ both",   style="magenta")
        elif upload > download:
            direction_txt = Text("↑ uploading", style="green")
        else:
            direction_txt = Text("↓ downloading", style="blue")

        table.add_row(
            local_dev,
            hostname,
            service,
            proto,
            human_bytes(upload),
            human_bytes(download),
            direction_txt,
            last_seen,
        )

    return table


def sniff_thread(iface: str, local_prefix: str):
    conf.verb = 0
    sniff(
        iface=iface,
        prn=lambda pkt: packet_callback(pkt, local_prefix),
        store=False,
    )


def main():
    parser = argparse.ArgumentParser(description="Local network OSINT monitor")
    parser.add_argument("-i", "--iface",  default="eth0",        help="Network interface (e.g. eth0, wlan0)")
    parser.add_argument("-p", "--prefix", default="192.168.",    help="Local subnet prefix to identify LAN devices")
    args = parser.parse_args()

    console.print(f"[bold green]Starting monitor on [cyan]{args.iface}[/cyan] "
                  f"(local prefix: {args.prefix})[/bold green]")
    console.print("[dim]HTTPS traffic is encrypted — you can see IPs/hosts but not content.[/dim]\n")

    # Start sniffer in a background daemon thread
    t = threading.Thread(
        target=sniff_thread,
        args=(args.iface, args.prefix),
        daemon=True
    )
    t.start()

    # Live-updating dashboard
    with Live(build_table(), refresh_per_second=1/REFRESH_HZ, screen=False) as live:
        try:
            while True:
                time.sleep(REFRESH_HZ)
                live.update(build_table())
        except KeyboardInterrupt:
            console.print("\n[bold red]Stopped.[/bold red]")


if __name__ == "__main__":
    main()
