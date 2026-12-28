"""Compare two nmap scans of a network: new devices, missing devices, changed ports."""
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


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("before")
    p.add_argument("after")
    a = p.parse_args(argv)
    try:
        changes = compare(load_scan(a.before), load_scan(a.after))
    except (OSError, ValueError, ET.ParseError) as e:
        p.error(str(e))
    print("\n".join(changes) or "No change")
    return 1 if changes else 0


if __name__ == "__main__":
    raise SystemExit(main())
