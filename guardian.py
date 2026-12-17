import csv
import ipaddress
import os
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime


import yaml
from netmiko import ConnectHandler

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PLAYBOOK = "deploy_golden.yaml"
INVENTORY = "inventory.yaml"
POLICY_FILE = "desired_state.yaml"
WORKERS = None
ANSIBLE_TIMEOUT = 300

CSV_COLUMNS = ["timestamp", "cycle", "device", "code", "item",
               "expected", "actual", "status", "action"]


def log(text=""):
    print(text, flush=True)


def stamp(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def now():
    return datetime.now()


def path(name):
    return os.path.join(BASE_DIR, name)


def load_policy():
    with open(path(POLICY_FILE)) as f:
        return yaml.safe_load(f)


def load_devices():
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
    bad = []
    if "__" in str(policy.get("syslog_server", "")):
        bad.append("syslog_server di desired_state.yaml belum diisi (masih __NAC_IP__)")
    for d in devices:
        if "__" in d["ip"]:
            bad.append(f"IP {d['name']} di inventory.yaml belum diisi (masih {d['ip']})")
    if bad:
        raise SystemExit("[GUARDIAN] STOP:\n  - " + "\n  - ".join(bad))


def loopback_expected(lb):
    prefix = ipaddress.ip_network(f"{lb['ip']}/{lb['mask']}", strict=False).prefixlen
    return f"up {lb['ip']}/{prefix} {lb['description']}"


def expected_items(dev, policy):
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


def result(code, item, expected, actual, ok):
    return {"code": code, "item": item, "expected": expected, "actual": actual,
            "status": "COMPLIANT" if ok else "DRIFT"}

def check_hostname(name, prompt, xyz):
    expected = f"{name}-{xyz}"
    actual = prompt.strip().rstrip("#>").strip()
    ok = actual == expected
    return result("GS-01", "hostname", expected,
                  actual if ok else f"renamed to {actual}", ok)


def check_syslog(output, syslog_ip):
    present = False
    for line in output.splitlines():
        parts = line.split()
        if parts[:3] == ["logging", "host", syslog_ip]:
            present = True

    return result("GS-02", "syslog", f"logging host {syslog_ip}",
                  "present" if present else "missing", present)


def check_loopback(output, lb):
    expected = loopback_expected(lb)
    lines = [l.strip() for l in output.splitlines()]

    if f"interface {lb['name']}".lower() not in [l.lower() for l in lines]:
        return result("GS-03", lb["name"], expected, "missing", False)
    problems = []
    if "shutdown" in lines:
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
    vid, want = str(vl["id"]), str(vl["name"])
    actual = "missing"
    for line in output.splitlines():
        m = re.match(r"^(\d+)\s+(\S+)", line)
        if m and m.group(1) == vid:
            actual = m.group(2) if m.group(2) == want else f"renamed to {m.group(2)}"
    return result("GS-04", f"VLAN {vid}", want, actual, actual == want)


def poll_device(dev, policy):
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
    except Exception as e:
        return {"device": dev["name"], "error": type(e).__name__, "checks": []}


def poll_all(devices, policy):
    with ThreadPoolExecutor(max_workers=WORKERS or len(devices)) as pool:
        return list(pool.map(lambda d: poll_device(d, policy), devices))


def run_ansible(hosts):
    limit = ",".join(sorted(hosts))
    cmd = ["ansible-playbook", "-i", INVENTORY, PLAYBOOK, "--limit", limit]
    out = {"cmd": " ".join(cmd), "limit": limit, "rc": None, "recap": [], "error": ""}
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=ANSIBLE_TIMEOUT, cwd=BASE_DIR)

        out["rc"] = p.returncode
        text = p.stdout + "\n" + p.stderr
        if "PLAY RECAP" in p.stdout:
            tail = p.stdout.split("PLAY RECAP")[-1]
            out["recap"] = [l.rstrip() for l in tail.splitlines() if "ok=" in l]
        if p.returncode != 0:
            lines = [l.strip() for l in text.splitlines() if l.strip()]
            err = [l for l in lines if "ERROR" in l or "fatal" in l]
            out["error"] = (err or lines or ["unknown error"])[0]
    except subprocess.TimeoutExpired:
        out["rc"] = "timeout"
        out["error"] = f"ansible-playbook melebihi {ANSIBLE_TIMEOUT} detik"
    except FileNotFoundError:
        out["rc"] = "not-found"
        out["error"] = "ansible-playbook tidak ditemukan"
    return out


def report_path(xyz):
    return path(f"incident_report_{xyz}.md")

def csv_path(xyz):
    return path(f"monitoring_log_{xyz}.csv")


def init_csv(xyz):
    p = csv_path(xyz)
    if not os.path.exists(p) or os.path.getsize(p) == 0:
        with open(p, "w", newline="") as f:
            csv.writer(f, lineterminator="\n").writerow(CSV_COLUMNS)


def write_rows(xyz, rows):
    with open(csv_path(xyz), "a", newline="") as f:
        csv.writer(f, lineterminator="\n").writerows(rows)


def append_report(xyz, text):
    with open(report_path(xyz), "a") as f:
        f.write(text)

def count_incidents(xyz):
    p = report_path(xyz)
    if not os.path.exists(p):
        return 0
    with open(p) as f:
        return sum(1 for l in f if l.startswith("## Incident #"))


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


def process_cycle(cycle, ts, results, devices, policy, state):
    xyz = str(policy["npm_xyz"])
    max_attempts = int(policy["guardian"]["max_heal_attempts"])
    drift = [(r["device"], c) for r in results for c in r["checks"] if c["status"] == "DRIFT"]
    drifted = sorted({dev for dev, _ in drift})
    unreachable = [r["device"] for r in results if r["error"]]
    drift_keys = {(dev, c["code"]) for dev, c in drift}

    actions = {}
    recovered_keys = set()
    inc = state["incident"]

    if drift:
        if inc is None:
            state["incident_no"] += 1
            inc = state["incident"] = {"id": state["incident_no"], "start": ts,
                                       "attempts": 0, "escalated": False}

            lines = [f"## Incident #{inc['id']} - detected {stamp(ts)}",
                     "| Device | Code | Item | Actual |",
                     "|---|---|---|---|"]

            lines += [f"| {dev} | {c['code']} | {c['item']} | {c['actual']} |" for dev, c in drift]
            append_report(xyz, "\n".join(lines) + "\n\n")
        if inc["attempts"] < max_attempts:
            inc["attempts"] += 1
            n = inc["attempts"]
            log(f"  [AUTO-HEAL] attempt {n}/{max_attempts}: {PLAYBOOK} "
                f"--limit {','.join(drifted)}")

            log("    (menunggu ansible-playbook, 55-85 detik itu normal)")
            run = run_ansible(drifted)
            log("    PLAY RECAP ****")
            for line in run["recap"]:
                log(f"    {line.strip()}")
            if run["rc"] != 0:
                log(f"    {run['error']}")
            report = [f"### Remediation attempt {n}",

                      "```",

                      f"{run['cmd']} -> exit {run['rc']}"]

            report += [l.strip() for l in run["recap"]]
            if run["rc"] != 0:
                report.append(run["error"])
            report += ["```", ""]
            append_report(xyz, "\n".join(report) + "\n")
            action = "TRIGGER_ANSIBLE"
        else:
            log("  [ESCALATE] auto-heal limit reached, waiting for a human")
            if not inc["escalated"]:
                inc["escalated"] = True
                append_report(xyz, f"### Escalation ({stamp(ts)})\n"
                                   f"Still drifting after {max_attempts} remediation attempts.\n\n")

            action = "ESCALATE_HUMAN"
        for key in drift_keys:
            actions[key] = action
    elif inc is not None and not unreachable:
        ttr = int((ts - inc["start"]).total_seconds())
        append_report(xyz, f"### Verified recovered ({ts.strftime('%H:%M:%S')})\n"
                           f"Time to recover: {ttr} s after {inc['attempts']} attempt(s).\n\n")

        log(f"  [RECOVERED] incident #{inc['id']} closed, time to recover {ttr}s")
        state["incident"] = None

    current_ok = {(r["device"], c["code"]) for r in results for c in r["checks"]
                  if c["status"] == "COMPLIANT"}

    recovered_keys = state["prev_drift"] & current_ok
    state["prev_drift"] = drift_keys | {k for k in state["prev_drift"] if k[0] in unreachable}
    return build_rows(cycle, ts, results, devices, policy, actions, recovered_keys)


def main(max_cycles=None):
    policy = load_policy()
    devices = load_devices()
    preflight(policy, devices)
    xyz = str(policy["npm_xyz"])
    interval = int(policy["guardian"]["poll_interval"])
    init_csv(xyz)
    state = {"incident": None, "incident_no": count_incidents(xyz), "prev_drift": set()}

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
            rows = process_cycle(cycle, ts, results, devices, policy, state)
            write_rows(xyz, rows)
            if max_cycles is not None and cycle >= max_cycles:

                break
            time.sleep(interval)

    except KeyboardInterrupt:
        log("\n[GUARDIAN] dihentikan (Ctrl+C)")


if __name__ == "__main__":

    main()
