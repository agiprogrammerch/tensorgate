# QuishStrike — ASCII / Unicode QR Phishing Toolkit

**Part of TensorGate** · Developed by **Arush Shakya**

QuishStrike is TensorGate's credential-capture toolkit. It serves a local
phishing page, renders its URL as an ASCII/Unicode QR code, optionally
publishes it through a tunnel, and records what the page collects.

> **TensorGate component.** QuishStrike only runs when launched from
> TensorGate, which sets the `TENSORGATE_LAUNCHED` handshake. Running
> `quishstrike.py` directly prints
> `QuishStrike only runs under TensorGate.` and exits.

---

## Launching

From the TensorGate main menu, press:

```
q    → QuishStrike
```

---

## Prerequisites

* Flask — serves the phishing page
* qrcode[pil] and Pillow — QR rendering
* requests, telemetry transport
* cloudflared or ngrok — public URL (optional)

Install with `pip install -r requirements.txt` from the TensorGate project root. That single file covers TensorGate and every sub-project.

## Templates

Eleven templates ship in `templates/`:

```
deepseek  discord  facebook  generic  google  hotmail
instagram  microsoft  nvidia  youtube  zoho
```

`generic` is the fallback whenever a template cannot be rendered.

---

## Usage

### Interactive mode

Launch from TensorGate, pick a template from the menu, and QuishStrike
starts the server, prints the public URL, and renders the QR code.

```bash
TENSORGATE_LAUNCHED=1 python3 QuishStrike/quishstrike.py
```

### Command line

```bash
quishstrike [-h] [-t TEMPLATE] [-l] [-p PORT] [-u URL] [--ascii-only]
```

| Flag                        | Meaning                                      |
|-----------------------------|----------------------------------------------|
| `-t`, `--template TEMPLATE` | template to serve (see `--list`)             |
| `-l`, `--list`              | list available templates                     |
| `-p`, `--port PORT`         | local port, default 8080; auto-bumps if busy |
| `-u`, `--url URL`           | public URL override, skips the tunnel        |
| `--ascii-only`              | print only the ASCII QR code                 |
| `-h`, `--help`              | show usage and exit                          |


---

## What the page serves

The Flask app exposes four routes:

| Route          | Method | Purpose                                     |
|----------------|--------|---------------------------------------------|
| `/`            | GET    | serve the template, assign a session cookie |
| `/login`       | POST   | receive submitted credentials               |
| `/collect`     | POST   | receive a leaked WebRTC IP                  |
| `/fingerprint` | POST   | receive a browser fingerprint               |

Submitted data is written to `logs/captures.db` (SQLite) and correlated
into a per-device profile. Delivery to Telegram and ntfy.sh goes through
TensorGate's shared notification bridge.

Loopback and unspecified WebRTC addresses (`127.0.0.1`, `0.0.0.0`,
`0.x`) are discarded.

---

## Output

* **Capture database:** `QuishStrike/logs/captures.db` — tables
  `captures`, `webrtc_leaks`, `fingerprints`, `device_profiles`.
* **Notifications:** Telegram and ntfy.sh, via TensorGate's bridge.
* **QR codes:** rendered to the terminal, or as an image when configured.

---

## Notes and limits

* The served interface binds to `0.0.0.0` by default; it is reachable by
  anything that can route to the host.
* Fingerprint values arriving as JSON are normalised to scalars before
  storage, so a malformed payload cannot discard a whole record.
* Concurrency safety is not claimed.
