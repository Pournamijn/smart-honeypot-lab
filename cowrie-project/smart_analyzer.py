#!/usr/bin/env python3
"""
Smart analyzer for Cowrie logs  -  this is YOUR innovation on top of Cowrie.

It reads Cowrie's cowrie.json, classifies each attacker (port scan, brute force,
compromise, malware download), blocks repeat offenders, and draws an attacker map.

Usage:
  python smart_analyzer.py cowrie-logs/cowrie.json            live mode (Ctrl+C = summary + map)
  python smart_analyzer.py cowrie-logs/cowrie.json --once     read the file once and exit
  add --apply  to really create firewall rules (needs admin/root).
               Without it, the block command is only printed and saved.
"""

# ============================ INNOVATION ============================
# Cowrie only records attacker activity. This analyzer adds a decision
# layer on top of it, in four parts:
#   1. Classification: each event is labelled PORT_SCAN, BRUTE_FORCE,
#      COMPROMISE or MALWARE_DOWNLOAD (see handle()).
#   2. Weighted strikes: attacks add strikes, and malware counts double
#      (MALWARE_WEIGHT). An IP is blocked at BLOCK_STRIKES (see strike()).
#   3. Automated response: block() adds a firewall rule (netsh on Windows,
#      iptables on Linux). Rules are only printed unless --apply is given.
#   4. Visualisation: write_map() places every attacker on a Leaflet map
#      with their attack types and block status.
# All thresholds are in the SETTINGS block below, so detection can be tuned
# without changing the logic.
# ====================================================================
import argparse
import ipaddress
import json
import os
import platform
import re
import subprocess
import time
import urllib.request
from collections import Counter, defaultdict, deque
from datetime import datetime

# ===================== SETTINGS (change freely) =====================
SCAN_CONNECTS = 5      # this many connections ...
SCAN_WINDOW = 10       # ... within this many seconds = PORT_SCAN / flooding
BRUTE_ATTEMPTS = 5     # this many login attempts = BRUTE_FORCE
MALWARE_WEIGHT = 2     # a malware download counts as this many strikes
BLOCK_STRIKES = 3      # strikes before an IP is blocked
NEVER_BLOCK = {"127.0.0.1", "::1"}
# Attackers on your own LAN/Docker have no real location. With DEMO_GEO = True
# they get sample cities on the map, labelled "(demo location)".
DEMO_GEO = True
# ====================================================================

DOWNLOAD_RE = re.compile(r"\b(?:wget|curl|tftp|ftpget)\b", re.I)
URL_RE = re.compile(r"(?:https?|ftp)://\S+", re.I)


class Info:
    def __init__(self):
        self.strikes = 0
        self.attempts = 0
        self.connects = deque()
        self.kinds = set()
        self.compromised = False
        self.blocked = False


infos = defaultdict(Info)
alerts = Counter()
events_seen = Counter()
captured = []            # (ip, url)
seen_downloads = set()
blocked = []


def event_time(ev):
    try:
        return datetime.fromisoformat(ev["timestamp"].replace("Z", "+00:00")).timestamp()
    except Exception:
        return time.time()


def block(ip, apply):
    info = infos[ip]
    if ip in NEVER_BLOCK or info.blocked:
        return
    info.blocked = True
    blocked.append(ip)
    if platform.system() == "Windows":
        cmd = ["netsh", "advfirewall", "firewall", "add", "rule",
               f"name=Honeypot-block-{ip}", "dir=in", "action=block", f"remoteip={ip}"]
    else:   # Docker-published ports are filtered in the DOCKER-USER chain
        cmd = ["iptables", "-I", "DOCKER-USER", "-s", ip, "-j", "DROP"]
    print(f"[BLOCK] {ip}  ->  {' '.join(cmd)}")
    with open("blocked_ips.txt", "a") as f:
        f.write(ip + "\n")
    if apply:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True)
            print("        firewall rule", "added" if r.returncode == 0 else
                  f"FAILED: {r.stderr.strip() or r.stdout.strip()}")
        except Exception as e:
            print("        firewall rule FAILED:", e)


def strike(ip, kind, detail, apply, weight=1):
    info = infos[ip]
    info.strikes += weight
    info.kinds.add(kind)
    alerts[kind] += 1
    print(f"[ALERT] {ip} -> {kind} ({detail})  strikes {info.strikes}/{BLOCK_STRIKES}")
    if info.strikes >= BLOCK_STRIKES:
        block(ip, apply)


def handle(ev, apply):
    eid = ev.get("eventid", "")
    ip = ev.get("src_ip")
    if not ip:
        return
    events_seen[eid] += 1
    info = infos[ip]
    t = event_time(ev)

    if eid == "cowrie.session.connect":
        info.connects.append(t)
        while info.connects and t - info.connects[0] > SCAN_WINDOW:
            info.connects.popleft()
        if len(info.connects) >= SCAN_CONNECTS:
            strike(ip, "PORT_SCAN", f"{len(info.connects)} connections in {SCAN_WINDOW}s", apply)
            info.connects.clear()

    elif eid in ("cowrie.login.failed", "cowrie.login.success"):
        info.attempts += 1
        if info.attempts >= BRUTE_ATTEMPTS:
            strike(ip, "BRUTE_FORCE", f"{info.attempts} login attempts", apply)
            info.attempts = 0
        if eid == "cowrie.login.success" and not info.compromised:
            info.compromised = True
            strike(ip, "COMPROMISE", f"logged in as {ev.get('username')}/{ev.get('password')}", apply)

    elif eid == "cowrie.command.input":
        cmd = ev.get("input", "")
        if DOWNLOAD_RE.search(cmd):
            m = URL_RE.search(cmd)
            url = m.group(0) if m else cmd
            if (ip, url) not in seen_downloads:
                seen_downloads.add((ip, url))
                captured.append((ip, url))
                strike(ip, "MALWARE_DOWNLOAD", url[:80], apply, weight=MALWARE_WEIGHT)

    elif eid == "cowrie.session.file_download":
        url = ev.get("url") or ev.get("outfile", "file")
        if (ip, url) not in seen_downloads:
            seen_downloads.add((ip, url))
            captured.append((ip, url))
            strike(ip, "MALWARE_DOWNLOAD", url[:80], apply, weight=MALWARE_WEIGHT)


# ----------------------- attacker locations -----------------------
DEMO_CITIES = [("Moscow, Russia", 55.75, 37.62), ("Beijing, China", 39.90, 116.40),
               ("Sao Paulo, Brazil", -23.55, -46.63), ("Lagos, Nigeria", 6.52, 3.38),
               ("Hanoi, Vietnam", 21.03, 105.85), ("Frankfurt, Germany", 50.11, 8.68)]


def locate(ip):
    try:
        private = ipaddress.ip_address(ip).is_private
    except ValueError:
        private = True
    if private:
        if DEMO_GEO:
            c = DEMO_CITIES[sum(map(ord, ip)) % len(DEMO_CITIES)]
            return {"place": c[0] + " (demo location)", "lat": c[1], "lon": c[2]}
        return None
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,city,lat,lon"
        with urllib.request.urlopen(url, timeout=3) as r:
            d = json.load(r)
        if d.get("status") == "success":
            return {"place": f"{d['city']}, {d['country']}", "lat": d["lat"], "lon": d["lon"]}
    except Exception:
        pass
    return None


MAP_HTML = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>Attacker map</title>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css"/>
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<style>html,body,#map{height:100%;margin:0}</style></head><body><div id="map"></div>
<script>
var data = __MARKERS__;
var map = L.map('map').setView([20, 0], 2);
L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png',
  {maxZoom: 18, attribution: '&copy; OpenStreetMap contributors'}).addTo(map);
data.forEach(function (m) {
  L.circleMarker([m.lat, m.lon], {radius: 10, color: 'red', fillOpacity: 0.6})
    .addTo(map)
    .bindPopup('<b>' + m.ip + '</b><br>' + m.place + '<br>Attacks: ' +
               m.kinds.join(', ') + (m.blocked ? '<br><b>BLOCKED</b>' : ''));
});
</script></body></html>"""


def write_map():
    markers = []
    for ip, info in infos.items():
        if not info.kinds:
            continue
        loc = locate(ip)
        if loc:
            markers.append({"ip": ip, "place": loc["place"], "lat": loc["lat"],
                            "lon": loc["lon"], "kinds": sorted(info.kinds),
                            "blocked": info.blocked})
    if not markers:
        print("Map          : no attacker could be located")
        return
    data = json.dumps(markers).replace("</", "<\\/")
    with open("attack_map.html", "w", encoding="utf-8") as f:
        f.write(MAP_HTML.replace("__MARKERS__", data))
    print("Map saved    : attack_map.html (open it in a browser)")


def summary():
    print("\n==================== SUMMARY ====================")
    print("Events read  :", dict(events_seen))
    print("Attacks found:", dict(alerts))
    print("Blocked IPs  :", blocked or "none")
    if captured:
        print("Malware URLs captured:")
        for ip, url in captured:
            print(f"   {ip} -> {url}")
    write_map()


def follow(path, once):
    while not os.path.exists(path):
        if once:
            raise SystemExit(f"File not found: {path}")
        print("waiting for", path, "...")
        time.sleep(2)
    with open(path, encoding="utf-8", errors="ignore") as f:
        while True:
            line = f.readline()
            if line:
                yield line
                continue
            if once:
                return
            time.sleep(0.5)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("logfile")
    p.add_argument("--once", action="store_true", help="read the file once and exit")
    p.add_argument("--apply", action="store_true", help="really add firewall rules")
    args = p.parse_args()
    print(f"Analyzing {args.logfile}  (firewall rules: {'ON' if args.apply else 'print only'})")
    try:
        for line in follow(args.logfile, args.once):
            try:
                handle(json.loads(line), args.apply)
            except json.JSONDecodeError:
                continue
    except KeyboardInterrupt:
        pass
    summary()


if __name__ == "__main__":
    main()
