# Security Policy

**TensorGate v1.0** — Developed by Arush Shakya

---

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

Only the latest release receives security fixes. There is no long-term
support branch.

---

## Reporting a Vulnerability

Do **not** open a public issue for a security problem.

Instead:

1. Contact the maintainer privately using the details in
   [`README.md`](README.md) or [`LICENSE`](LICENSE).
2. Include a description, the affected component and version, the steps to
   reproduce, and the impact you believe it has.
3. Allow reasonable time for a fix before any public disclosure.

Please do not include live credentials, real victim data, or captured
material in your report.

---

## Dual-Use Notice

TensorGate includes capabilities intended for **authorized security
testing, digital forensics, and incident response** only: network
monitoring, credential-capture simulation, Android device testing, payload
generation, and memory acquisition.

Use it exclusively on systems you own or are explicitly authorized to
test. You are solely responsible for ensuring your use is lawful. The
maintainer accepts no liability for misuse.

---

## Not Yet Implemented

### Password attack integration — not integrated

**TensorGate does not integrate password attacks.** The `Password Attacks`
menu entry is a placeholder that only instructs the operator to run
`hashcat` or `hydra` manually:

```python
def password_attacks():
    print("[*] Password Attacks")
    print("[!] Use hashcat/hydra manually.")
```

`hydra`, `hashcat`, and `john` appear in `SYSTEM_TOOLS` solely so the
environment check can report whether they are installed. TensorGate never
invokes them and implements no cracking workflow.

Related to this:

- `log_cracked_password()` and `notify_password_cracked()` exist in
  `tensorgate.py` but have **no caller**, so no code path currently writes
  the `cracked_passwords` table or sends a crack notification.
- Those helpers are nevertheless a latent exposure: the
  `cracked_passwords` table stores passwords in **cleartext**, and
  `notify_password_cracked()` would broadcast them to Telegram and ntfy.sh
  in plaintext. Both are unsafe to wire up as they stand.

### Other deliberately absent capabilities

- **No authentication or authorization** in the HTTP API beyond the
  deny-by-default case allow-list. It is a read-only surface with no
  transport security, request signing, auditing, or rate limiting.
- **No concurrency control.** Manifest writes are atomic per operation,
  but two processes writing the same manifest can race.
- **No secret rotation, expiry, or access auditing** in the secret
  manager.

---

## Credential Handling

**`config.json` currently holds plaintext credentials** — Telegram bot
token, ntfy topic, and third-party API keys. It is listed in `.gitignore`
and must never be committed to a public repository.

Recommendations:

1. **Rotate any credential that has ever been committed** or exposed.
2. Move secrets into the store in `core/secrets.py`
   (`SecretManager`), which keeps them outside the repository and supports
   at-rest encryption with a master passphrase.
3. Set `TENSORGATE_SECRETS_PATH` and `TENSORGATE_SECRETS_MASTER` through
   your environment, not through a file inside the project.

The release check `credential_leakage` scans source and tests for any
credential value present in `config.json` and fails if one is found, so
this cannot regress silently.

### Notifications carry data

Notifications are delivered to **both** Telegram and ntfy.sh and include
operational detail such as device IPs, MAC addresses, and hostnames.
Treat both channels as equivalent to your log store: they are third-party
services, and the ntfy topic is effectively a shared password.

---

## Security-Relevant Design Decisions

What the codebase deliberately does:

- **Case isolation at the manager boundary.** Every retrieval, filter, and
  write is scoped to one case; a case ID cannot reach another case's data.
- **Atomic manifest writes.** Data is written to a temporary file and then
  renamed, so an interrupted write cannot leave a half-written manifest.
- **Read-only filtering.** Filtering and retrieval never create files or
  directories and never mutate stored records.
- **Bounded metadata.** Record metadata nesting is capped, so deeply nested
  input is rejected cleanly instead of crashing a recursive consumer.
- **Shell-metacharacter quoting.** Every value interpolated into an
  `adb`/`scrcpy` command is quoted, so a device serial, IP, path, or
  package name cannot inject a command. Commands are also time-bounded.
- **Path containment.** Resource and report deletion refuse any path that
  would escape its directory, rejecting absolute paths and `..` traversal.
- **Untrusted input normalization.** Fingerprint values arriving as JSON
  are normalized to scalars before storage, so a malformed payload cannot
  discard a record.
- **No single-channel silent failure.** Telegram messages use HTML parse
  mode with escaped text, so a hostname or file name containing
  underscores cannot make a message fail and reach only one channel.
- **No hardcoded paths.** Filesystem locations are resolved at runtime, so
  the platform is not tied to one account or install path.
- **Validation before storage.** Numeric bounds, enum values, blank
  strings, and contradictory ranges are rejected with explicit errors;
  booleans, NaN, and infinities are refused where numbers are required.

---

## Operational Security

- **Root is required.** TensorGate needs root for network interfaces and
  kernel modules. Everything it launches inherits that privilege, so
  review sub-project prerequisites (`adb`, `scrcpy`, Volatility 3, built
  kernel modules) before running.
- **QuishStrike binds to `0.0.0.0`** by default. The served pages are
  reachable by anything that can route to the host. Restrict exposure
  deliberately.
- **MemQuarry loads a kernel module** built for your running kernel. A
  kernel update means rebuilding.
- **`logs/`, `cases/`, and `reports/`** hold operational and investigative
  data. They are ignored by git but are not encrypted at rest.
- **SQLite migration** (`core/database.py`) mirrors manifests to a local
  database; that file is not encrypted either.

---

## Scope of This Document

This policy covers the TensorGate platform and its bundled sub-projects.
Third-party components shipped inside it — `bulk_extractor`, TestDisk /
PhotoRec, YARA, Flask, Pillow, and the Python packages in
`requirements.txt` — are governed by their own licenses and their own
security policies.

