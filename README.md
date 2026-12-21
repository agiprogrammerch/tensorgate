# TensorGate

**Version 1.1.0** · Modular cybersecurity case-management and analysis platform

TensorGate is a case-scoped investigation platform. A case holds evidence,
a timeline, findings, and indicators of compromise; around that core it
provides reporting, resource registry, secrets management, background
jobs, a read-only HTTP API, analytics, and a controlled migration path to
SQLite. It also bundles eight specialist analysis tools as first-class
components.

**Author & Maintainer:** [Arush Shakya](https://github.com/agiprogrammerch) · [@agi_programmer](https://instagram.com/agi_programmer) · agiprogrammer@protonmail.com · https://arushshakya.vercel.app/
---

> ## ⚠️ First step: configure `config.json`
>
> **Before running TensorGate, open `config.json` in the project root and
> enter your own information.** The file ships with placeholder and
> example values, and several features will not work until it is filled
> in.
>
> At minimum, review:
>
> - **`telegram`** — `bot_token` and `chat_id` for notifications.
> - **`ntfy`** — your `topic`, `priority`, and `enabled` flag. Notifications
>   go to **both** Telegram and ntfy; configure both or deliberately
>   disable one.
> - **`network`** — your network interfaces, gateway, subnet, and IPs.
> - **`apis`** — keys for Virustotal, Shodan, IPinfo, and other providers
>   used by the OSINT modules.
> - **`paths`** — any local paths your environment uses.
> - **`mode`**, **`deauth_detector`**, **`heatmap`** — operational settings.
>
> Sub-projects read their own section from this same file (for example
> `quishstrike` and `forensicwave`); they do not keep separate config
> files. **`config.json` is the single place to configure everything.**
>
> Never commit a filled-in `config.json` to a public repository — it
> contains live credentials. It is listed in `.gitignore`.

---

## Contents

- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Architecture](#architecture)
- [Sub-projects](#sub-projects)
- [Data layout](#data-layout)
- [Configuration](#configuration)
- [Testing](#testing)
- [Release verification](#release-verification)
- [Versioning](#versioning)
- [License](#license)

---

## Requirements

- **Python 3.11 or newer**
- **Linux** (several components require root and Linux-specific tooling)
- The packages listed in [`requirements.txt`](requirements.txt)

Install everything with:

```bash
pip install -r requirements.txt
```

That single file covers TensorGate and every sub-project. It lists only
what each component actually imports — verified by AST-scanning all 94
Python files in the repository rather than trusting hand-maintained lists.

Some components additionally need **system tools or bundled binaries** that
pip does not install — `adb`, `scrcpy`, `yara`, `bulk_extractor`, kernel
headers, and Volatility 3 among them. Each sub-project's own README lists
what it needs; see [Sub-projects](#sub-projects).

## Installation

```bash
git clone <repository-url>
cd tensorgate
pip install -r requirements.txt
```

Then edit `config.json` as described above.

To install the core package itself (it exposes the `tensorgate-doctor`
console command):

```bash
pip install .
```

## Quick start

**Verify the environment first.** This is the fastest way to confirm
everything is in place:

```bash
python3 -m core.doctor
```text
─ TensorGate Doctor ─

[PASS] project: Project root valid: /home/you/tensorgate
[PASS] core: 7 required core modules present.
[PASS] directories: All required runtime directories are present.
[PASS] config: Configuration is valid JSON with 12 top-level keys.
[PASS] python: Python 3.11.x is running.
[PASS] tools: All required command-line tools are available.
[PASS] registry: All 8 external modules are registered correctly.

Summary: 7 PASS | 0 WARN | 0 FAIL
```

The command exits non-zero if any check fails, so it is usable in scripts.

**Run the platform:**

```bash
sudo python3 tensorgate.py
```

TensorGate must run as root: several capabilities manipulate network
interfaces and load kernel modules. An interactive menu presents the
available modules. Each sub-project is launched from that menu, and each
refuses to run outside TensorGate (see
[TensorGate-only components](#tensorgate-only-components)).

## Architecture

TensorGate is built from single-purpose managers under `core/`. Case-scoped
data lives in JSON manifests; the SQLite mirror is opt-in and derived.

| Module | Responsibility |
|---|---|
| `core/cases.py` | `CaseManager` — case records and directory handling |
| `core/evidence.py` | `EvidenceManager` — artifact registration and SHA-256 verification |
| `core/timeline.py` | `TimelineManager` — chronological events |
| `core/findings.py` | `FindingsManager` — analytical findings |
| `core/iocs.py` | `IOCManager` — indicators of compromise |
| `core/relationships.py` | `RelationshipValidator` — standalone cross-manager reference validation |
| `core/reports.py` | `ReportEngine` — case reports as JSON and Markdown |
| `core/database.py` | SQLite migration with backup, verification, and rollback |
| `core/secrets.py` | `SecretManager` — application secrets outside the repository |
| `core/jobs.py` | `JobManager` — background jobs with an explicit lifecycle |
| `core/api.py` | `DashboardAPI` — read-only HTTP API |
| `core/analytics.py` | `AnalyticsEngine` — reproducible case metrics |
| `core/release.py` | `ReleaseChecker` — the release-readiness battery |
| `core/doctor.py` | Environment diagnostics |
| `core/config.py`, `core/paths.py` | Configuration and filesystem locations |
| `core/executor.py`, `core/logging.py`, `core/output.py`, `core/registry.py` | Process execution, logging, artifacts, module registry |

Design points worth knowing:

- **Manifests stay JSON.** The storage format is unchanged; the SQLite
  mirror is generated and verified, never the source of truth.
- **Writes are atomic.** Manifests are written to a temporary file and
  renamed, so an interrupted write cannot leave a half-written manifest.
- **Reads are read-only.** Filtering and retrieval never create files or
  directories.
- **Case isolation is enforced at the manager boundary.** Every retrieval
  and filter is scoped to one case.
- **Missing, invalid, and corrupt are different things.** A missing record,
  an invalid input, an unknown case, and an unreadable manifest are
  distinct errors, deliberately never conflated.
- **No hardcoded paths.** Filesystem locations are resolved at runtime from
  the project root or the invoking user's home directory, so the platform
  runs wherever it is checked out.

### TensorGate-only components

The sub-projects are components, not standalone tools. Each carries a
launch handshake: when run directly, it prints
`only runs under TensorGate` and exits 1. TensorGate sets
`TENSORGATE_LAUNCHED=1` on every launch path and passes the active case ID
where relevant, so evidence registration keeps working.

This keeps one entry point, one configuration file, and one notification
policy. To run a component manually during development, prefix the command
with `TENSORGATE_LAUNCHED=1`.

### Notifications

Every notification is delivered to **both** Telegram and ntfy.sh through a
single shared bridge. Both channels are configured in the project
`config.json`, and the startup check validates each one. Messages use
HTML parse mode with escaped text, so a hostname or file name containing
underscores cannot silently fail one channel.

## Sub-projects

| Key | Component | Purpose |
|---|---|---|
| `k` | **DARKVECTOR** | Android pentesting: device control, APK analysis, network and vulnerability scanning, exploitation, payload generation, reporting |
| `a` | **DroidOverwatch** | Android device management over ADB: connection, screen, files, apps, messaging, logs |
| `q` | **QuishStrike** | Credential-capture toolkit: served pages, QR codes, tunnels, and correlation |
| `f` | **ForensicWave** | Audio forensics: DSP analysis, transcription, multilingual keyword detection, context scoring, AI, PDF/DOCX reports |
| `e` | **EntitySieve** | Entity extraction over `bulk_extractor` against files, trees, and images |
| `y` | **MYTH** | YARA-based malware analysis across files, trees, processes, and images |
| `l` | **MemQuarry** | Volatile memory acquisition and Volatility 3 analysis |
| `r` | **NovaMend** | Data recovery via TestDisk and PhotoRec |

Each has its own README covering capabilities, prerequisites, usage, and
output locations. Each is installed by the single root
`requirements.txt`.

## Data layout

```text
tensorgate/
├── tensorgate.py          Platform entry point (requires root)
├── shared_notify.py       Notification bridge (Telegram + ntfy.sh)
├── config.json            Single source of configuration truth
├── requirements.txt       Dependencies for the whole project
├── core/                  Platform modules
├── tests/                 Regression suite
└── <sub-project>/         The eight components, each with a README
```

Runtime data:

```text
cases/CASE-XXX/
├── case.json
├── evidence/              # registered artifacts + manifest.json
├── timeline/              # events.json
├── findings/              # manifest.json
├── iocs/                  # manifest.json
├── reports/               # report.json + report.md
└── jobs/                  # manifest.json + per-job artifacts

reports/                   # Component reports
logs/                      # Application logs
```

All locations are resolved through `core/paths.py`; nothing is hardcoded.

## Configuration

TensorGate reads `config.json` from the project root via `core.config`.
Sections include `telegram`, `ntfy`, `network`, `apis`, `deauth_detector`,
`heatmap`, `mode`, `paths`, plus one section per sub-project (such as
`quishstrike` and `forensicwave`). Sub-projects do not keep configuration
files of their own — they read their section from this one file, so there
is a single place to administer.

**Remember to enter your own details in `config.json` before running.**
See the warning at the top of this README.

## Testing

```bash
python3 -m pytest -q
```

The suite covers the core managers, the API, the job lifecycle, the
database migration, notifications, each sub-project, and the release
checks. Current status: **1438 passed, 10 skipped**.

Ten tests are skipped when ForensicWave's audio stack (`librosa` and
friends) is not installed. They run and pass when it is, rather than
claiming coverage they do not have.

The release (`tests/test_release.py`), architecture
(`tests/test_architecture.py`), and coupling
(`tests/test_tensorgate_coupling.py`) suites account for **110
passed**. The full collection also imports QuishStrike's optional
`qrcode` and `Pillow` dependencies when they are installed.

`check_test_suite` is covered by isolated tests that assert a non-zero
pytest exit code is surfaced as a check failure and that a
`subprocess.TimeoutExpired` from the suite run propagates through the
check; the full suite itself is never recursively launched by those
tests.

## Release verification

`core/release.py` runs the release-readiness battery. It reports `ready`
only when every check passes:

```bash
python3 -c "from core.release import ReleaseChecker; \
print(ReleaseChecker().run().to_dict())"
```

| Check | Verifies |
|---|---|
| compilation | Every module and test file compiles |
| dependency_discipline | `core/` is standard-library only |
| debug_leftovers | No debug statements or work markers |
| hardcoded_paths | Paths resolve through `core.paths` and the user's home |
| documentation | Packaging metadata and sub-project READMEs |
| manifest_integrity | Every stored JSON document parses |
| credential_leakage | No credential from `config.json` appears in source |
| gitignore_coverage | Runtime and secret artifacts are ignored |
| checkpoint_integrity | Any recorded checkpoint verifies |
| packaging | `pyproject.toml` declares the project |
| test_suite | The full regression suite passes |

### Checkpoint integrity

`checkpoint_integrity` verifies every recorded checkpoint directory
against its `SHA256SUMS`; mismatch and missing-file failures are
preserved. An absent `~/.tensorgate-checkpoints` is not a release-gate
failure: the check reports `0 checkpoints verified` and passes, so
environments without recorded checkpoints clear the gate gracefully.
Existing checkpoint directories retain full SHA256SUMS verification.

## Versioning

TensorGate follows semantic versioning. The current release is **1.1.0**.

## Developer & Maintainer

TensorGate is designed, built, and maintained by **Arush Shakya**.

|               |                                                         |
|---------------|---------------------------------------------------------|
| **Developer** | Arush Shakya                                            |
| **Role**      | Author & Maintainer                                     |
| **GitHub**    | [@agiprogrammerch](https://github.com/agiprogrammerch)  |
| **Instagram** | [@agi_programmer](https://instagram.com/agi_programmer) |
| **Email**     | agiprogrammer@protonmail.com                            |
| **Website**   | https://arushshakya.vercel.app/                         |

TensorGate is an independent, single-maintainer project. All architecture,
implementation, testing, and documentation are original work by the author
unless otherwise noted in [LICENSE](LICENSE), which also credits the
third-party components bundled with each sub-project.

### Contributing

Contributions are welcome. Please:

1. Open an issue describing the change before submitting a pull request.
2. Keep `core/` free of third-party dependencies — the standard library
   only.
3. Add tests for new behaviour and keep the full suite green
   (`python3 -m pytest -q`).
4. Run the release check before submitting
   (`python3 -c "from core.release import ReleaseChecker; print(ReleaseChecker().run().to_dict())"`).
5. Read [SECURITY.md](SECURITY.md) before touching anything
   credential-related.

### Reporting issues

For bugs and feature requests, use GitHub Issues. For security matters, do
**not** open a public issue — see the private reporting process described in
[SECURITY.md](SECURITY.md).

## License

TensorGate is proprietary software. See [LICENSE](LICENSE) for the full
terms, including the acceptable-use and third-party notices sections.

## Security

See [SECURITY.md](SECURITY.md) for the supported versions, how to report a
vulnerability, the dual-use notice, and the list of capabilities that are
deliberately **not** implemented — including password attack integration.

> Dual-use: this platform includes capabilities for authorized security
> testing only. Use it exclusively on systems you own or are explicitly
> authorized to test.

