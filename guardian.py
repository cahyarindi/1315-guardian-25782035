
#!/usr/bin/env python3

"""guardian.py - Automation Network Guardian (PIE 1315 Final Project)

 

Part 1 WATCH (Minggu 14): cek GS-01..GS-04 ke 7 perangkat sekaligus (thread), tulis CSV.

(Part 2 HEAL ditambahkan di Minggu 15.)

 

Jalankan dari folder project:  python3 guardian.py   (berhenti: Ctrl+C)

"""

import csv

import ipaddress

import os

import re

import time

from concurrent.futures import ThreadPoolExecutor

from datetime import datetime

 

import yaml

from netmiko import ConnectHandler

 

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

INVENTORY = "inventory.yaml"

POLICY_FILE = "desired_state.yaml"

WORKERS = None                    # None = 1 thread per perangkat (paralel); 1 = serial (logbook no 1)

 

CSV_COLUMNS = ["timestamp", "cycle", "device", "code", "item",

               "expected", "actual", "status", "action"]

 

 

# util

def log(text=""):

    print(text, flush=True)

 

 

def stamp(dt):

    return dt.strftime("%Y-%m-%d %H:%M:%S")

 

 

def now():

    return datetime.now()

 


 

def path(name):

    return os.path.join(BASE_DIR, name)

 

 

# baca data

def load_policy():

    """desired_state.yaml = satu-satunya sumber kebenaran (Single Source of Truth)."""

    with open(path(POLICY_FILE)) as f:

        return yaml.safe_load(f)

 

 

def load_devices():

    """Perangkat dibaca dari inventory.yaml (format Ansible): nama, role, IP, login."""

    with open(path(INVENTORY)) as f:

        inv = yaml.safe_load(f)

    common = inv["all"].get("vars", {})

    devices = []

    for group, body in inv["all"]["children"].items():

        role = "router" if group.startswith("router") else "switch"

        for name, hostvars in (body.get("hosts") or {}).items():

            v = {**common, **(hostvars or {})}

            devices.append({

                "name": name,

                "role": role,

                "ip": str(v["ansible_host"]),

                "netmiko": {

                    "device_type": "cisco_ios",

                    "host": str(v["ansible_host"]),

                    "username": v["ansible_user"],

                    "password": v["ansible_password"],

                    "secret": v.get("ansible_become_password", v["ansible_password"]),

                    "conn_timeout": 10,

                },

            })

    return devices

 

 

def preflight(policy, devices):

    """Hentikan lebih awal kalau placeholder __XXX__ belum diisi."""


    bad = []

    if "__" in str(policy.get("syslog_server", "")):

        bad.append("syslog_server di desired_state.yaml belum diisi (masih __NAC_IP__)")

    for d in devices:

        if "__" in d["ip"]:

            bad.append(f"IP {d['name']} di inventory.yaml belum diisi (masih {d['ip']})")

    if bad:

        raise SystemExit("[GUARDIAN] STOP:\n  - " + "\n  - ".join(bad))

 

 

# nilai harapan

def loopback_expected(lb):

    prefix = ipaddress.ip_network(f"{lb['ip']}/{lb['mask']}", strict=False).prefixlen

    return f"up {lb['ip']}/{prefix} {lb['description']}"

 

 

def expected_items(dev, policy):

    """Daftar (code, item, expected) untuk satu perangkat: selalu 3 baris per siklus."""

    xyz = str(policy["npm_xyz"])

    items = [("GS-01", "hostname", f"{dev['name']}-{xyz}"),

             ("GS-02", "syslog", f"logging host {policy['syslog_server']}")]

    if dev["role"] == "router":

        lb = policy["router_policy"]["loopback"]

        items.append(("GS-03", lb["name"], loopback_expected(lb)))

    else:

        vl = policy["switch_policy"]["critical_vlan"]

        items.append(("GS-04", f"VLAN {vl['id']}", vl["name"]))

    return items

 

 

# 4 check

def result(code, item, expected, actual, ok):

    return {"code": code, "item": item, "expected": expected, "actual": actual,

            "status": "COMPLIANT" if ok else "DRIFT"}

 

 

def check_hostname(name, prompt, xyz):

    """GS-01: hostname diambil dari prompt (find_prompt), harus <name>-<XYZ>."""

    expected = f"{name}-{xyz}"

    actual = prompt.strip().rstrip("#>").strip()


    ok = actual == expected

    return result("GS-01", "hostname", expected,

                  actual if ok else f"renamed to {actual}", ok)

 

 

def check_syslog(output, syslog_ip):

    """GS-02: ada baris 'logging host <IP NAC>' di running-config."""

    present = False

    for line in output.splitlines():

        parts = line.split()

        if parts[:3] == ["logging", "host", syslog_ip]:

            present = True

    return result("GS-02", "syslog", f"logging host {syslog_ip}",

                  "present" if present else "missing", present)

 

 

def check_loopback(output, lb):

    """GS-03 (router): Loopback ada, tidak shutdown, IP/mask dan description sesuai."""

    expected = loopback_expected(lb)

    lines = [l.strip() for l in output.splitlines()]

    if f"interface {lb['name']}".lower() not in [l.lower() for l in lines]:

        return result("GS-03", lb["name"], expected, "missing", False)

    problems = []

    if "shutdown" in lines:                       # baris persis 'shutdown' (bukan 'no shutdown')

        problems.append("shutdown")

    ip_line = next((l for l in lines if l.startswith("ip address ")), None)

    want_ip = f"ip address {lb['ip']} {lb['mask']}"

    if ip_line != want_ip:

        problems.append(f"ip {ip_line[11:] if ip_line else 'missing'}")

    desc_line = next((l for l in lines if l.startswith("description ")), None)

    if desc_line != f"description {lb['description']}":

        problems.append(f"description {desc_line[12:] if desc_line else 'missing'}")

    ok = not problems

    return result("GS-03", lb["name"], expected, "OK" if ok else " + ".join(problems), ok)

 

 

def check_vlan(output, vl):

    """GS-04 (switch): VLAN 500+N ada di 'show vlan brief' dengan nama GUARDIAN_<XYZ>."""

    vid, want = str(vl["id"]), str(vl["name"])

    actual = "missing"


    for line in output.splitlines():

        m = re.match(r"^(\d+)\s+(\S+)", line)

        if m and m.group(1) == vid:

            actual = m.group(2) if m.group(2) == want else f"renamed to {m.group(2)}"

    return result("GS-04", f"VLAN {vid}", want, actual, actual == want)

 

 

# polling

def poll_device(dev, policy):

    """Satu sesi SSH per perangkat. Worker TIDAK BOLEH raise: error dikembalikan."""

    xyz = str(policy["npm_xyz"])

    try:

        with ConnectHandler(**dev["netmiko"]) as conn:

            conn.enable()

            prompt = conn.find_prompt()

            syslog_out = conn.send_command("show running-config | include logging host")

            checks = [check_hostname(dev["name"], prompt, xyz),

                      check_syslog(syslog_out, str(policy["syslog_server"]))]

            if dev["role"] == "router":

                lb = policy["router_policy"]["loopback"]

                out = conn.send_command(f"show running-config interface {lb['name']}")

                checks.append(check_loopback(out, lb))

            else:

                out = conn.send_command("show vlan brief")

                checks.append(check_vlan(out, policy["switch_policy"]["critical_vlan"]))

        return {"device": dev["name"], "error": None, "checks": checks}

    except Exception as e:                        # unreachable, timeout, auth gagal, dst.

        return {"device": dev["name"], "error": type(e).__name__, "checks": []}

 

 

def poll_all(devices, policy):

    """Semua perangkat sekaligus (ThreadPoolExecutor). Urutan hasil = urutan inventory."""

    with ThreadPoolExecutor(max_workers=WORKERS or len(devices)) as pool:

        return list(pool.map(lambda d: poll_device(d, policy), devices))

 

 

# file bukti

def csv_path(xyz):

    return path(f"monitoring_log_{xyz}.csv")

 


 

def init_csv(xyz):

    p = csv_path(xyz)

    if not os.path.exists(p) or os.path.getsize(p) == 0:   # header cukup sekali

        with open(p, "w", newline="") as f:

            csv.writer(f, lineterminator="\n").writerow(CSV_COLUMNS)

 

 

def write_rows(xyz, rows):

    with open(csv_path(xyz), "a", newline="") as f:

        csv.writer(f, lineterminator="\n").writerows(rows)

 

 

# satu siklus

def print_results(results):

    for r in results:

        if r["error"]:

            log(f"  [UNREACHABLE] {r['device']} ({r['error']})")

            continue

        for c in r["checks"]:

            if c["status"] == "COMPLIANT":

                log(f"  [OK]    {r['device']} {c['code']} {c['item']}")

            else:

                log(f"  [DRIFT] {r['device']} {c['code']} {c['item']}: "

                    f"expected {c['expected']}, actual {c['actual']}")

 

 

def build_rows(cycle, ts, results, devices, policy, actions, recovered_keys):

    """Satu baris CSV per check per perangkat (7 x 3 = 21 baris per siklus)."""

    by_name = {d["name"]: d for d in devices}

    rows = []

    for r in results:

        dev = r["device"]

        if r["error"]:

            for code, item, expected in expected_items(by_name[dev], policy):

                rows.append([ts, cycle, dev, code, item, expected, r["error"],

                             "UNREACHABLE", "NONE"])

            continue

        for c in r["checks"]:

            key = (dev, c["code"])


            if c["status"] == "DRIFT":

                action = actions.get(key, "NONE")

            elif key in recovered_keys:

                action = "VERIFIED_RECOVERED"

            else:

                action = "NONE"

            rows.append([ts, cycle, dev, c["code"], c["item"], c["expected"],

                         c["actual"], c["status"], action])

    return rows

 

 

# main

def main(max_cycles=None):

    policy = load_policy()

    devices = load_devices()

    preflight(policy, devices)

    xyz = str(policy["npm_xyz"])

    interval = int(policy["guardian"]["poll_interval"])

    init_csv(xyz)

 

    log(f"[GUARDIAN-{xyz}] monitoring {', '.join(d['name'] for d in devices)} every {interval}s")

    cycle = 0

    try:

        while max_cycles is None or cycle < max_cycles:

            cycle += 1

            ts = now()

            log(f"\n[{stamp(ts)}] === cycle {cycle} ===")

            t0 = time.time()

            results = poll_all(devices, policy)

            took = time.time() - t0

            print_results(results)

            log(f"  polled {len(devices)} devices in {took:.1f}s")

            # >> Part 2 (heal) ditambahkan di Minggu 15

            rows = build_rows(cycle, ts, results, devices, policy, {}, set())

            write_rows(xyz, rows)

            if max_cycles is not None and cycle >= max_cycles:

                break

            time.sleep(interval)

    except KeyboardInterrupt:

        log("\n[GUARDIAN] dihentikan (Ctrl+C)")


 

 

if __name__ == "__main__":

    main()

EOFcat > guardian.py << 'EOF'

#!/usr/bin/env python3

"""guardian.py - Automation Network Guardian (PIE 1315 Final Project)

 

Part 1 WATCH (Minggu 14): cek GS-01..GS-04 ke 7 perangkat sekaligus (thread), tulis CSV.

(Part 2 HEAL ditambahkan di Minggu 15.)

 

Jalankan dari folder project:  python3 guardian.py   (berhenti: Ctrl+C)

"""

import csv

import ipaddress

import os

import re

import time

from concurrent.futures import ThreadPoolExecutor

from datetime import datetime

 

import yaml

from netmiko import ConnectHandler

 

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

INVENTORY = "inventory.yaml"

POLICY_FILE = "desired_state.yaml"

WORKERS = None                    # None = 1 thread per perangkat (paralel); 1 = serial (logbook no 1)

 

CSV_COLUMNS = ["timestamp", "cycle", "device", "code", "item",

               "expected", "actual", "status", "action"]

 

 

# util

def log(text=""):

    print(text, flush=True)

 

 

def stamp(dt):

    return dt.strftime("%Y-%m-%d %H:%M:%S")

 

 

def now():

    return datetime.now()

 


 

def path(name):

    return os.path.join(BASE_DIR, name)

 

 

# baca data

def load_policy():

    """desired_state.yaml = satu-satunya sumber kebenaran (Single Source of Truth)."""

    with open(path(POLICY_FILE)) as f:

        return yaml.safe_load(f)

 

 

def load_devices():

    """Perangkat dibaca dari inventory.yaml (format Ansible): nama, role, IP, login."""

    with open(path(INVENTORY)) as f:

        inv = yaml.safe_load(f)

    common = inv["all"].get("vars", {})

    devices = []

    for group, body in inv["all"]["children"].items():

        role = "router" if group.startswith("router") else "switch"

        for name, hostvars in (body.get("hosts") or {}).items():

            v = {**common, **(hostvars or {})}

            devices.append({

                "name": name,

                "role": role,

                "ip": str(v["ansible_host"]),

                "netmiko": {

                    "device_type": "cisco_ios",

                    "host": str(v["ansible_host"]),

                    "username": v["ansible_user"],

                    "password": v["ansible_password"],

                    "secret": v.get("ansible_become_password", v["ansible_password"]),

                    "conn_timeout": 10,

                },

            })

    return devices

 

 

def preflight(policy, devices):

    """Hentikan lebih awal kalau placeholder __XXX__ belum diisi."""


    bad = []

    if "__" in str(policy.get("syslog_server", "")):

        bad.append("syslog_server di desired_state.yaml belum diisi (masih __NAC_IP__)")

    for d in devices:

        if "__" in d["ip"]:

            bad.append(f"IP {d['name']} di inventory.yaml belum diisi (masih {d['ip']})")

    if bad:

        raise SystemExit("[GUARDIAN] STOP:\n  - " + "\n  - ".join(bad))

 

 

# nilai harapan

def loopback_expected(lb):

    prefix = ipaddress.ip_network(f"{lb['ip']}/{lb['mask']}", strict=False).prefixlen

    return f"up {lb['ip']}/{prefix} {lb['description']}"

 

 

def expected_items(dev, policy):

    """Daftar (code, item, expected) untuk satu perangkat: selalu 3 baris per siklus."""

    xyz = str(policy["npm_xyz"])

    items = [("GS-01", "hostname", f"{dev['name']}-{xyz}"),

             ("GS-02", "syslog", f"logging host {policy['syslog_server']}")]

    if dev["role"] == "router":

        lb = policy["router_policy"]["loopback"]

        items.append(("GS-03", lb["name"], loopback_expected(lb)))

    else:

        vl = policy["switch_policy"]["critical_vlan"]

        items.append(("GS-04", f"VLAN {vl['id']}", vl["name"]))

    return items

 

 

# 4 check

def result(code, item, expected, actual, ok):

    return {"code": code, "item": item, "expected": expected, "actual": actual,

            "status": "COMPLIANT" if ok else "DRIFT"}

 

 

def check_hostname(name, prompt, xyz):

    """GS-01: hostname diambil dari prompt (find_prompt), harus <name>-<XYZ>."""

    expected = f"{name}-{xyz}"

    actual = prompt.strip().rstrip("#>").strip()


    ok = actual == expected

    return result("GS-01", "hostname", expected,

                  actual if ok else f"renamed to {actual}", ok)

 

 

def check_syslog(output, syslog_ip):

    """GS-02: ada baris 'logging host <IP NAC>' di running-config."""

    present = False

    for line in output.splitlines():

        parts = line.split()

        if parts[:3] == ["logging", "host", syslog_ip]:

            present = True

    return result("GS-02", "syslog", f"logging host {syslog_ip}",

                  "present" if present else "missing", present)

 

 

def check_loopback(output, lb):

    """GS-03 (router): Loopback ada, tidak shutdown, IP/mask dan description sesuai."""

    expected = loopback_expected(lb)

    lines = [l.strip() for l in output.splitlines()]

    if f"interface {lb['name']}".lower() not in [l.lower() for l in lines]:

        return result("GS-03", lb["name"], expected, "missing", False)

    problems = []

    if "shutdown" in lines:                       # baris persis 'shutdown' (bukan 'no shutdown')

        problems.append("shutdown")

    ip_line = next((l for l in lines if l.startswith("ip address ")), None)

    want_ip = f"ip address {lb['ip']} {lb['mask']}"

    if ip_line != want_ip:

        problems.append(f"ip {ip_line[11:] if ip_line else 'missing'}")

    desc_line = next((l for l in lines if l.startswith("description ")), None)

    if desc_line != f"description {lb['description']}":

        problems.append(f"description {desc_line[12:] if desc_line else 'missing'}")

    ok = not problems

    return result("GS-03", lb["name"], expected, "OK" if ok else " + ".join(problems), ok)

 

 

def check_vlan(output, vl):

    """GS-04 (switch): VLAN 500+N ada di 'show vlan brief' dengan nama GUARDIAN_<XYZ>."""

    vid, want = str(vl["id"]), str(vl["name"])

    actual = "missing"


    for line in output.splitlines():

        m = re.match(r"^(\d+)\s+(\S+)", line)

        if m and m.group(1) == vid:

            actual = m.group(2) if m.group(2) == want else f"renamed to {m.group(2)}"

    return result("GS-04", f"VLAN {vid}", want, actual, actual == want)

 

 

# polling

def poll_device(dev, policy):

    """Satu sesi SSH per perangkat. Worker TIDAK BOLEH raise: error dikembalikan."""

    xyz = str(policy["npm_xyz"])

    try:

        with ConnectHandler(**dev["netmiko"]) as conn:

            conn.enable()

            prompt = conn.find_prompt()

            syslog_out = conn.send_command("show running-config | include logging host")

            checks = [check_hostname(dev["name"], prompt, xyz),

                      check_syslog(syslog_out, str(policy["syslog_server"]))]

            if dev["role"] == "router":

                lb = policy["router_policy"]["loopback"]

                out = conn.send_command(f"show running-config interface {lb['name']}")

                checks.append(check_loopback(out, lb))

            else:

                out = conn.send_command("show vlan brief")

                checks.append(check_vlan(out, policy["switch_policy"]["critical_vlan"]))

        return {"device": dev["name"], "error": None, "checks": checks}

    except Exception as e:                        # unreachable, timeout, auth gagal, dst.

        return {"device": dev["name"], "error": type(e).__name__, "checks": []}

 

 

def poll_all(devices, policy):

    """Semua perangkat sekaligus (ThreadPoolExecutor). Urutan hasil = urutan inventory."""

    with ThreadPoolExecutor(max_workers=WORKERS or len(devices)) as pool:

        return list(pool.map(lambda d: poll_device(d, policy), devices))

 

 

# file bukti

def csv_path(xyz):

    return path(f"monitoring_log_{xyz}.csv")

 


 

def init_csv(xyz):

    p = csv_path(xyz)

    if not os.path.exists(p) or os.path.getsize(p) == 0:   # header cukup sekali

        with open(p, "w", newline="") as f:

            csv.writer(f, lineterminator="\n").writerow(CSV_COLUMNS)

 

 

def write_rows(xyz, rows):

    with open(csv_path(xyz), "a", newline="") as f:

        csv.writer(f, lineterminator="\n").writerows(rows)

 

 

# satu siklus

def print_results(results):

    for r in results:

        if r["error"]:

            log(f"  [UNREACHABLE] {r['device']} ({r['error']})")

            continue

        for c in r["checks"]:

            if c["status"] == "COMPLIANT":

                log(f"  [OK]    {r['device']} {c['code']} {c['item']}")

            else:

                log(f"  [DRIFT] {r['device']} {c['code']} {c['item']}: "

                    f"expected {c['expected']}, actual {c['actual']}")

 

 

def build_rows(cycle, ts, results, devices, policy, actions, recovered_keys):

    """Satu baris CSV per check per perangkat (7 x 3 = 21 baris per siklus)."""

    by_name = {d["name"]: d for d in devices}

    rows = []

    for r in results:

        dev = r["device"]

        if r["error"]:

            for code, item, expected in expected_items(by_name[dev], policy):

                rows.append([ts, cycle, dev, code, item, expected, r["error"],

                             "UNREACHABLE", "NONE"])

            continue

        for c in r["checks"]:

            key = (dev, c["code"])


            if c["status"] == "DRIFT":

                action = actions.get(key, "NONE")

            elif key in recovered_keys:

                action = "VERIFIED_RECOVERED"

            else:

                action = "NONE"

            rows.append([ts, cycle, dev, c["code"], c["item"], c["expected"],

                         c["actual"], c["status"], action])

    return rows

 

 

# main

def main(max_cycles=None):

    policy = load_policy()

    devices = load_devices()

    preflight(policy, devices)

    xyz = str(policy["npm_xyz"])

    interval = int(policy["guardian"]["poll_interval"])

    init_csv(xyz)

 

    log(f"[GUARDIAN-{xyz}] monitoring {', '.join(d['name'] for d in devices)} every {interval}s")

    cycle = 0

    try:

        while max_cycles is None or cycle < max_cycles:

            cycle += 1

            ts = now()

            log(f"\n[{stamp(ts)}] === cycle {cycle} ===")

            t0 = time.time()

            results = poll_all(devices, policy)

            took = time.time() - t0

            print_results(results)

            log(f"  polled {len(devices)} devices in {took:.1f}s")

            # >> Part 2 (heal) ditambahkan di Minggu 15

            rows = build_rows(cycle, ts, results, devices, policy, {}, set())

            write_rows(xyz, rows)

            if max_cycles is not None and cycle >= max_cycles:

                break

            time.sleep(interval)

    except KeyboardInterrupt:

        log("\n[GUARDIAN] dihentikan (Ctrl+C)")


 

 

if __name__ == "__main__":

    main()

