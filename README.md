# PocketSec OS

**English** · [Русский](README.ru.md)

PocketSec OS is a keyboard-driven toolkit for network diagnostics and device maintenance on the **M5Stack Cardputer ADV**. It combines an interactive shell with a launcher for Wi-Fi, SSH, network checks, public certificate lookups, microSD files, and Grove sensors.

## What you can do

- Discover nearby 2.4 GHz Wi-Fi networks and BLE advertisements. Monitor the associated access point for deauthentication bursts, changes in channel or security mode, and sudden drops in signal strength.
- Inventory local IPv4 neighbors from the ARP cache and services announced through mDNS. Check a specific TCP endpoint, resolve a hostname, or inspect an HTTP(S) response.
- Open an interactive SSH session with a password or a private key from microSD. Verify the server fingerprint before the first login.
- Query Certificate Transparency logs directly over HTTPS. Read previously downloaded Cert Spotter JSON offline and save reports to microSD.
- Manage files, calculate SHA-256 hashes, run simple local scripts, and read the built-in accelerometer or supported Grove I²C sensors.

## Build and flash

You need a Cardputer ADV, a USB-C data cable, and [PlatformIO Core or PlatformIO IDE](https://docs.platformio.org/en/latest/core/installation/index.html). Use a FAT32 microSD card for files, reports, and optional configuration.

From the project directory, run the following commands.

```sh
pio run -e cardputer-adv
pio run -e cardputer-adv -t upload
```

If the upload cannot connect, switch the Cardputer off, hold `G0`, plug in the USB-C cable, then release `G0`. If the device stays in download mode after upload, restart it. [M5Stack download mode guide](https://docs.m5stack.com/en/core/Cardputer-Adv#download-mode)

## First run

The launcher shows the Wi-Fi and battery status. Start typing to open the shell immediately, or select **Terminal**.

| Key | Action |
| --- | --- |
| `Tab` | Open the launcher from the shell or advance to the next item |
| `Fn+;` / `Fn+.` | Move up or down. Scroll output in the shell |
| `Fn+,` / `Fn+/` | Move left or right between tiles. In a command list, `Fn+,` returns to the tiles |
| `Enter` | Open a section or run a command. Commands with arguments prefill the input and show their syntax |
| `Del` | Go back one level in the launcher or delete a character in the shell |
| `Fn` + backtick | Close the launcher or cancel the current input |

To connect to Wi-Fi, enter `join Home WiFi` with your network name. Type the password on the Cardputer keyboard and press `Enter`. For an open network, leave the password empty. The firmware saves the last successful profile to local flash and tries it at startup. `wifi-reconnect` uses that profile, `leave` disconnects, and `wifi-forget` removes the saved profile and disconnects.

Once connected, try these commands in the Cardputer shell.

```text
wifi
lan-save
ct example.com
```

Use `help` for a grouped command list or `help ct` for the syntax and description of one command. The USB serial terminal uses 115200 baud and accepts LF or CR line endings. Send `?` to read the running firmware version.

## Command reference

| Section | Commands |
| --- | --- |
| Network | `lan [service]`, `lan-stop`, `tcp <host> <port\|common>`, `dns <name>`, `http <URL>`, `head <URL>`, `server [IP]`, `health`, `status` |
| Wireless | `wifi`, `scan`, `join <SSID>`, `wifi-reconnect`, `leave`, `watch on`, `watch off`, `watch status`, `ble`, `wifi-forget` |
| SSH | `ssh <user@host> [port]`, `ssh-key <user@host> [port]`, `ssh-forget <host> [port]` |
| OSINT | `ct <domain>`, `ct-all <domain>`, `ct-file <path>`, `lookup <type> <domain>`, `rdap <IPv4>`, `asn <IPv4>`, `vt <hash>` |
| microSD | `ls [path]`, `cat <path>`, `sd`, `sha256 <path>`, `run <path>`, `mkdir`, `write`, `append`, `cp`, `mv`, `rm`, `rmdir` |
| Reports | `send-report <destination>`, `send-report-key <destination>`, `lan-save [service]`, `report`, `osint-report`, `osint-clear` |
| Device | `sysinfo`, `battery`, `imu`, `sht`, `lux`, `ina`, `i2c`, `config`, `help [command]`, `clear` |

### Network checks and reports

`lan` pings the directly connected IPv4 subnet using the Wi-Fi subnet mask. It also reads the ARP cache and looks for mDNS announcements for `http`, `https`, `ipp`, and `ssh`. `lan ssh` limits the mDNS query to SSH announcements. `[Ping]` means the address returned an ICMP Echo Reply. Devices that ignore ping can still appear through ARP or mDNS. Use `lan-stop` to end the sweep and show the results collected so far.

`lan-save` also saves `devices.csv`, `source.txt`, and one `<IPv4>.txt` file per address on microSD in a new `/lan-*/` directory. The CSV includes a `ping_reply` column. Each inventory stores up to 256 addresses and 32 mDNS service entries. Use `tcp <IP> <port>` to check whether an individual endpoint accepts TCP connections.

Run `tcp 192.168.1.42 common` to check ports 22, 80, and 3389 on one device in the connected Wi-Fi subnet. A `/32` also identifies one device. For a wider range, `tcp 192.168.1.0/24 common` lists matching addresses from the latest `lan` or `lan-save` and shows the command to run for each address. Use `report` to save the terminal output to microSD.

`http` and `head` show the status and selected response headers. For a GET, `http` also shows up to 512 bytes of the body. For HTTPS, put a trusted PEM CA certificate at `/http-ca.pem` on microSD. The firmware synchronizes its clock as needed and verifies the server certificate.

`status` shows the Cardputer's Wi-Fi connection, IP address, gateway, and DNS server. `health` checks internet access by resolving `example.com` over HTTPS.

`watch on` monitors the BSSID of the connected access point. It reports deauthentication bursts, changes in channel or security mode, and drops in RSSI. It also checks for open access points advertising the same SSID. Treat alerts as observations to investigate. `watch status` displays the count and signal range. [Espressif Wi-Fi API](https://docs.espressif.com/projects/esp-idf/en/v4.4.4/esp32s3/api-reference/network/esp_wifi.html)

### Public lookups

With Wi-Fi connected, the Cardputer queries each provider directly over HTTPS. Public DNS, RDAP, and ASN lookups require no API key.

- `lookup MX example.org` queries Cloudflare for public DNS records. Available types are `A`, `AAAA`, `MX`, `TXT`, and `NS`. [Cloudflare DNS over HTTPS](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/)
- `rdap 1.1.1.1` shows registration details for a public IPv4 address. It starts at ARIN and follows the TLS-verified redirect to the responsible regional registry when needed.
- `asn 1.1.1.1` shows the routing prefix and origin ASNs observed by RIPE RIS. [RIPEstat Network Info](https://stat.ripe.net/docs/data-api/api-endpoints/network-info.html)
- `vt <hash>` fetches VirusTotal's analysis counts for an MD5, SHA-1, or SHA-256 hash. Put your VirusTotal API key in `/virustotal.key` at the root of the microSD card as a single plain-text line. The command sends the hash and API key to VirusTotal. Use `sha256 <path>` to calculate a file's hash locally and `help vt` to see the key file requirements. [VirusTotal file report API](https://docs.virustotal.com/reference/file-info)

### Certificate Transparency

`ct example.com` queries Cert Spotter directly over HTTPS using an embedded Sectigo trust root. It shows up to five entries from the returned page of unexpired certificate issuances. Results describe issuances recorded in public logs. For offline use, place a Cert Spotter JSON array on microSD and run `ct-file /certs.json`. Both commands automatically save successful results to a new `/ct-*.md` file when microSD is available. [Cert Spotter API](https://sslmate.com/help/reference/ct_search_api_v1)

Use `ct-all example.com` to export every page of unexpired issuances available from Cert Spotter into a single `/ct-all-*.json` file in the microSD root. The JSON preserves every field returned for each issuance, including DNS names. If a timeout or rate limit stops the export, completed pages are saved to `/ct-all-*.partial.json`. For authenticated requests, save your Cert Spotter API key as one plain-text line in `/certspotter.key`. See `help ct-all`.

### SSH

Run `ssh admin@host.example` for password authentication. Add a port after the host to override port 22, as in `ssh admin@192.168.1.20 2222`. For key authentication, place an OpenSSH or PEM private key smaller than 8 KiB at `/ssh.key` and run `ssh-key admin@192.168.1.20`.

On the first connection, compare the SHA-256 fingerprint with the server's fingerprint obtained through a trusted channel. Enter `yes` if they match. The Cardputer saves the fingerprint for that host and port and rejects changes. After an authorized key rotation, use `ssh-forget <host> [port]` and verify the replacement fingerprint.

Type the password or key passphrase on the Cardputer. The SSH terminal uses `TERM=dumb` with a 32×8 text area. Use `Ctrl+C` to interrupt a command, `Ctrl+D` to send EOF, and `Fn` + backtick to disconnect.

### Send reports to an SSH server

Open **Reports → Upload report** and enter a destination such as `send-report admin@host.example:2222 /home/admin/reports`. The port defaults to 22 and the directory defaults to the account's SFTP starting directory. The destination directory must exist and be writable. For SSH key login, use `send-report-key` with `/ssh.key` on microSD.

In the picker, use `Fn+;` and `Fn+.` to move, Enter to open a folder or select a report, and Del to go back. The picker shows Markdown, CSV, JSON, and text files. Check the file and destination on the confirmation screen, then press Enter to send. `Fn` + backtick cancels the picker or an in-progress upload.

The firmware verifies the server's SSH fingerprint and uploads over SFTP in 2 KiB blocks. The selected file's name is published after the upload, and an existing destination file is preserved. If the connection drops before cleanup, the terminal shows the temporary `.pocketsec-*.part` path that may remain on the server.

### microSD and Grove

`report` exports shell history to `/report-*.md`. `osint-report` exports up to eight recent successful OSINT results to `/osint-*.md`. For commands with multiple arguments, put paths containing spaces in double quotes, as in `cp "old name.txt" "new name.txt"`.

To try local scripting, save this as `/check.ps` and run `run /check.ps` on the Cardputer. Scripts support comments, variables, `echo`, bounded repeats, and selected local read-only commands. Script files can be up to 4 KiB.

```text
# Local diagnostics
set title Cardputer ADV
echo ${title}
sysinfo
repeat 2 battery
ls /
```

The Grove port supports 3.3 V I²C logic. Use `i2c` to list device addresses, `sht` for SHT30/SHT31 temperature and humidity, `lux` for BH1750 illuminance, and `ina` for INA219 bus and shunt voltage.

## Optional companion service

The companion service is optional. Its host diagnostics are available through `health companion` and `status companion`.

On a trusted local network, replace `192.168.1.10` with your companion host's private IPv4 address. Run either the Python setup or the Docker setup from the project directory.

```sh
cd server
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn app:app --host 192.168.1.10 --port 8080
```

```sh
cd server
docker build -t pocketsec-server .
docker run --rm -p 192.168.1.10:8080:8080 pocketsec-server
```

On the Cardputer, enter `server 192.168.1.10`, then run `health companion` or `status companion`. To keep the address, save the following as `/pocketsec.json` on microSD. The firmware loads it at startup and when you run `config`.

```json
{"server":"192.168.1.10"}
```

## Project layout

- C++ firmware for ESP32-S3 using Arduino, M5Cardputer, M5GFX, LibSSH-ESP32, and ArduinoJson. [Firmware source](src/)
- PlatformIO board and dependency configuration. [platformio.ini](platformio.ini)
- Python FastAPI service and Dockerfile. [Companion source](server/)
