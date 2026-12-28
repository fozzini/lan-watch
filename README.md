# LAN watch

🇬🇧 Compares two nmap scans of a network and lists what changed: new devices, missing devices, ports opened or closed.

🇫🇷 Compare deux scans nmap d'un réseau et liste ce qui a changé : nouveaux équipements, équipements disparus, ports ouverts ou fermés.

## Use

Python 3.10 or later, no dependency.

Scan the network once as a reference, then again later:

```bash
sudo nmap -oX before.xml 192.168.1.0/24
sudo nmap -oX after.xml 192.168.1.0/24
python lan_watch.py before.xml after.xml
```

```text
MISSING   192.168.1.12 (Acme)
NEW       192.168.1.40 (Acme), open ports: 443/tcp
OPENED    192.168.1.9 (Acme) port 23/tcp telnet
```

A device is recognised by its MAC address, so a change of IP address is shown as a move.

## Tests

```bash
pip install pytest
pytest
```

## Limits

Use the same nmap options for both scans, otherwise the differences mean nothing. Scan only networks you are authorised to test.

## Next

- Scheduled scan with an e-mail alert
- List of approved devices

## Author

Florian Foezon, field service engineer (radar, naval communications, networks) · [foezon.com](https://foezon.com)

Licence [MIT](LICENSE)
