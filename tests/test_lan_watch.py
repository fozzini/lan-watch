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
