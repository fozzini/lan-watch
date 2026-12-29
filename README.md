# LAN watch

🇬🇧 Compares two nmap scans of a network and lists what changed: new devices, missing devices, ports opened or closed.

🇫🇷 Compare deux scans nmap d'un réseau et liste ce qui a changé : nouveaux équipements, équipements disparus, ports ouverts ou fermés.

<p dir="rtl">🇸🇦 يقارن بين فحصين لشبكة باستخدام nmap ويعرض ما تغيّر: أجهزة جديدة، أجهزة غائبة، منافذ فُتحت أو أُغلقت.</p>

## Use

Ubuntu 22.04 or later. Install nmap first:

```bash
sudo apt install nmap
```

Scan the network once as a reference, then again later:

```bash
sudo nmap -oX before.xml 192.168.1.0/24
sudo nmap -oX after.xml 192.168.1.0/24
python3 lan_watch.py before.xml after.xml
```

```text
MISSING   192.168.1.12 (Acme)
NEW       192.168.1.40 (Acme), open ports: 443/tcp
OPENED    192.168.1.9 (Acme) port 23/tcp telnet
```

A device is recognised by its MAC address, so a change of IP address is shown as a move.

To find devices that should not be there, write the approved MAC or IP addresses in a file, one per line:

```bash
python3 lan_watch.py after.xml --approved approved.txt
```

## Automatic check

`watch.sh` scans the network and compares it with the previous scan. With systemd it runs every hour:

```bash
sudo git clone https://github.com/fozzini/lan-watch /opt/lan-watch
sudo cp /opt/lan-watch/systemd/lan-watch.* /etc/systemd/system/
sudo systemctl edit --full lan-watch.service    # enter your network
sudo systemctl enable --now lan-watch.timer
journalctl -u lan-watch                         # results
```

If `/etc/lan-watch.approved` exists, it is used as the list of approved devices.

## Tests

```bash
sudo apt install python3-pytest
python3 -m pytest
```

## Limits

Without sudo, or through a router, nmap does not see MAC addresses. Use the same nmap options for both scans, otherwise the differences mean nothing. Scan only networks you are authorised to test.

## Author

Florian Foezon, field service engineer (radar, naval communications, networks) · [foezon.com](https://foezon.com)

Licence [MIT](LICENSE)
