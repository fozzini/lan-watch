"""Compare two nmap scans of a network, or one scan with a list of approved devices."""
import argparse
import xml.etree.ElementTree as ET


def load_scan(path):
    """Read an nmap XML file (nmap -oX). Returns {device key: details}."""
    root = ET.parse(path).getroot()
    if root.tag != "nmaprun":
        raise ValueError(f"{path} is not an nmap XML file")
    devices = {}
    for host in root.iter("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        addresses = {a.get("addrtype"): a for a in host.findall("address")}
        ip = next((addresses[t].get("addr") for t in ("ipv4", "ipv6") if t in addresses), None)
        if ip is None:
            continue
        mac = addresses.get("mac")
        name = host.find("hostnames/hostname")
        ports = {}
        for port in host.iter("port"):
            state = port.find("state")
            if state is not None and state.get("state") == "open":
                service = port.find("service")
                ports[f"{port.get('portid')}/{port.get('protocol')}"] = service.get("name", "") if service is not None else ""
        # The MAC follows a device whose IP address changes
        key = mac.get("addr") if mac is not None else ip
        devices[key] = {"ip": ip, "vendor": mac.get("vendor", "") if mac is not None else "",
                        "name": name.get("name") if name is not None else "", "ports": ports}
    return devices


def label(d):
    extra = d["name"] or d["vendor"]
    return f"{d['ip']} ({extra})" if extra else d["ip"]


def compare(before, after):
    changes = [f"NEW       {label(after[k])}, open ports: {', '.join(after[k]['ports']) or 'none'}"
               for k in after if k not in before]
    changes += [f"MISSING   {label(before[k])}" for k in before if k not in after]
    for k in before.keys() & after.keys():
        old, new = before[k], after[k]
        if old["ip"] != new["ip"]:
            changes.append(f"MOVED     {label(new)}, was {old['ip']}")
        changes += [f"OPENED    {label(new)} port {p} {new['ports'][p]}".rstrip() for p in new["ports"] if p not in old["ports"]]
        changes += [f"CLOSED    {label(new)} port {p} {old['ports'][p]}".rstrip() for p in old["ports"] if p not in new["ports"]]
    return sorted(changes)


def load_approved(path):
    """One MAC or IP address per line. Anything after # is a comment."""
    with open(path, encoding="utf-8") as f:
        return {line.split("#")[0].strip().upper() for line in f} - {""}


def unknown(scan, approved):
    return sorted(f"UNKNOWN   {label(d)}, {key}" if key != d["ip"] else f"UNKNOWN   {label(d)}"
                  for key, d in scan.items() if not {key.upper(), d["ip"].upper()} & approved)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("scan", nargs="+", help="nmap XML files: before and after, or only one with --approved")
    p.add_argument("--approved", metavar="FILE", help="list of approved MAC or IP addresses")
    a = p.parse_args(argv)
    if len(a.scan) > 2 or (len(a.scan) == 1 and not a.approved):
        p.error("give two scans, or one scan with --approved")
    try:
        scans = [load_scan(path) for path in a.scan]
        changes = compare(*scans) if len(scans) == 2 else []
        if a.approved:
            changes += unknown(scans[-1], load_approved(a.approved))
    except (OSError, ValueError, ET.ParseError) as e:
        p.error(str(e))
    print("\n".join(changes) or "Nothing to report")
    return 1 if changes else 0


if __name__ == "__main__":
    raise SystemExit(main())
