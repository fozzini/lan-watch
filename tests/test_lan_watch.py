import os
import subprocess
import pytest
from lan_watch import main


def scan(path, *hosts):
    body = ""
    for ip, mac, ports in hosts:
        body += f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/>'
        if mac:
            body += f'<address addr="{mac}" addrtype="mac" vendor="Acme"/>'
        body += "<ports>" + "".join(
            f'<port protocol="tcp" portid="{p}"><state state="open"/><service name="svc"/></port>' for p in ports)
        body += "</ports></host>"
    path.write_text(f"<nmaprun>{body}</nmaprun>")
    return str(path)


def test_changes(tmp_path, capsys):
    a = scan(tmp_path / "a.xml", ("10.0.0.1", "AA", [22]), ("10.0.0.2", "BB", []), ("10.0.0.3", None, [80]))
    b = scan(tmp_path / "b.xml", ("10.0.0.9", "AA", [22, 23]), ("10.0.0.3", None, []), ("10.0.0.4", "CC", [443]))
    assert main([a, b]) == 1
    assert capsys.readouterr().out.splitlines() == [
        "CLOSED    10.0.0.3 port 80/tcp svc", "MISSING   10.0.0.2 (Acme)", "MOVED     10.0.0.9 (Acme), was 10.0.0.1",
        "NEW       10.0.0.4 (Acme), open ports: 443/tcp", "OPENED    10.0.0.9 (Acme) port 23/tcp svc"]


def test_no_change(tmp_path):
    a = scan(tmp_path / "a.xml", ("10.0.0.1", "AA", [22]))
    assert main([a, a]) == 0


def test_wrong_file(tmp_path):
    f = tmp_path / "x.xml"
    f.write_text("<other/>")
    with pytest.raises(SystemExit):
        main([str(f), str(f)])


def test_approved_devices(tmp_path, capsys):
    a = scan(tmp_path / "a.xml", ("10.0.0.1", "AA", []), ("10.0.0.2", None, []), ("10.0.0.3", "CC", []))
    approved = tmp_path / "approved"
    approved.write_text("# site\naa  # router\n10.0.0.2\n")
    assert main([a, "--approved", str(approved)]) == 1
    assert capsys.readouterr().out == "UNKNOWN   10.0.0.3 (Acme), CC\n"


def test_one_scan_needs_a_list(tmp_path):
    with pytest.raises(SystemExit):
        main([scan(tmp_path / "a.xml")])


def test_watch_script(tmp_path):
    """watch.sh with a fake nmap: reference, no change, change."""
    fake = tmp_path / "nmap"
    fake.write_text('#!/bin/sh\ncp "$SCAN" "$2"\n')
    fake.chmod(0o755)
    a = scan(tmp_path / "a.xml", ("10.0.0.1", "AA", []))
    b = scan(tmp_path / "b.xml", ("10.0.0.1", "AA", [23]))
    codes = []
    for current in (a, a, b, b):
        env = os.environ | {"PATH": f"{tmp_path}:{os.environ['PATH']}", "SCAN": current,
                            "STATE_DIR": str(tmp_path / "state"), "APPROVED": "/none"}
        codes.append(subprocess.run(["./watch.sh", "10.0.0.0/24"], env=env).returncode)
    assert codes == [0, 0, 1, 0]
