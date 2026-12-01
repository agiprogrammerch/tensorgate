# DARKVECTOR — Advanced Android Pentesting Tool

**Part of TensorGate** · Developed by **Arush Shakya**

DARKVECTOR is TensorGate's Android device-assessment suite. It drives a
connected device over ADB, statically analyses APKs, scans the device
network, checks for common misconfigurations, exercises exported
components, generates payloads, and produces HTML/JSON reports.

> **TensorGate component.** DARKVECTOR is not a standalone tool. It only
> runs when launched from TensorGate, which sets the `TENSORGATE_LAUNCHED`
> handshake. Running `darkvector.py` directly prints
> `DARKVECTOR only runs under TensorGate.` and exits.

---

## Launching

From the TensorGate main menu, press:

```
k    → DARKVECTOR
```

---

## Prerequisites

* rich
* adb (Android Debug Bridge) — system package
* msfvenom — Metasploit Framework (payload generation)

Install with `pip install -r requirements.txt` from the TensorGate project root. That single file covers TensorGate and every sub-project.

## Capabilities

DARKVECTOR is built from seven modules:

| Module                  | Provides                                                                       |
|-------------------------|--------------------------------------------------------------------------------|
| `adb_manager`           | device listing, info, shell access, ADB over WiFi                              |
| `apk_analyzer`          | static APK analysis, permissions, secrets, exported components                 |
| `network_scanner`       | device IP, Wi-Fi info, port scan, subnet discovery                             |
| `vulnerability_scanner` | Android version CVE check, root detection, Frida detection, insecure storage   |
| `exploit_engine`        | exported activities, broadcast receivers, content providers, deep-link fuzzing |
| `payload_generator`     | msfvenom APK, intent payloads, reverse-shell one-liners                        |
| `report_generator`      | HTML, JSON, and table reports                                                  |

---

## Usage

### Interactive mode

Launch from TensorGate, or with the handshake set:

```bash
TENSORGATE_LAUNCHED=1 python3 darkvector/darkvector.py --interactive
```

Walk the menu by number. Each capability prompts for the target device
serial and any parameters it needs.

### Direct (non-interactive)

DARKVECTOR accepts a full set of flags so single actions can be scripted.

**Device inspection**
```bash
--devices                          list connected devices
--device SERIAL                    select the target device
--info                             device model, Android version, battery
--shell CMD                        run one ADB shell command
--adb-shell                        interactive ADB shell
--adb-wifi                         switch ADB to TCP mode
--screenshot                       capture the screen
--logcat [N]                       last N log lines
--packages {all,system,third_party,disabled}
--pull REMOTE   --push LOCAL REMOTE
```

**APK analysis**
```bash
--apk FILE                         statically analyse an APK
```

**Network**
```bash
--port-scan --target IP --ports PORTS
--wifi-info
--discover SUBNET                  e.g. 192.168.1.0
--ssl-pinning PKG
--mitm-guide
```

**Vulnerability**
```bash
--vuln-scan --pkg PKG
--cve-check
--root-check
```

**Exploitation**
```bash
--exploit MODULE
--activity CLASS  --action ACTION  --uri URI  --scheme SCHEME
--lhost IP  --lport PORT
```

**Payloads**
```bash
--payload TYPE  --payload-out FILE
--obfuscate-method {base64,hex}
--raw-payload CMD
--db-name DB
```

**Reporting**
```bash
--report {html,json,both,table}
--report-out FILE
--target-name NAME
```

`--version` / `-v` prints the version and banner.

---

## Output

Reports are written by `report_generator` to the path given with
`--report-out` (default `darkvector_report.html` / `.json` in the working
directory).

---

## Notes and limits

* Device-side operations need a device authorised for ADB debugging.
* Payload generation produces artefacts for authorised testing only; it
  does not deploy them.
* Concurrency safety is not claimed.
