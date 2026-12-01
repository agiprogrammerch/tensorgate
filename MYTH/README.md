# MYTH — Malware Yielding Threat Heuristics

**Part of TensorGate** · Developed by **Arush Shakya**

MYTH is TensorGate's YARA-based malware-analysis module. It compiles the
bundled rule set and scans files, directory trees, Linux processes, and
forensic/memory images for matches.

> **TensorGate component.** MYTH only runs when launched from TensorGate,
> which sets the `TENSORGATE_LAUNCHED` handshake. Running `myth.py`
> directly prints `MYTH only runs under TensorGate.` and exits.

---

## Launching

From the TensorGate main menu, press:

```
y    → MYTH
```

---

## Prerequisites

* yara 4.x — bundled at bin/yara
* yarac — bundled at bin/yarac
* make — only to build YARA from source as a last resort

Install with `pip install -r requirements.txt` from the TensorGate project root. That single file covers TensorGate and every sub-project.

## Bundled rules

| Rule file                               | Looks for                          |
|-----------------------------------------|------------------------------------|
| `myth_eicar_test.yar`                   | the standard antivirus test string |
| `myth_powershell_indicators.yar`        | PowerShell usage indicators        |
| `myth_windows_injection_indicators.yar` | process-injection indicators       |

---

## Usage

### Command line

```bash
myth.py --version                     print the engine version
myth.py --compile                     validate and recompile all rules
myth.py --scan <file>                 scan a single file
```

### Interactive menu

Launch from TensorGate, or with the handshake set:

```bash
TENSORGATE_LAUNCHED=1 python3 MYTH/myth.py
```

```
[1] Scan file
[2] Recursive directory scan
[3] Scan Linux process by PID
[4] Scan forensic/memory image
[5] Validate & compile rules
[6] List rules
[7] Engine status
[0] Return
```

`[2]` prompts for a thread count (1–32, default 2).
`[3]` prompts for a PID and rejects anything that is not a positive integer.
`[5]` forces a full recompile and reports the result.

---

## Output

Each scan creates `reports/myth/<timestamp>/` containing:

```
yara_output.txt     raw engine output (and stderr when present)
report.json         structured metadata: matches, engine version,
                    target, size, SHA-256, timing, exit code
```

When a TensorGate case is active **and** the scan succeeded, both files
are registered as evidence under the `malware_analysis` category.

---

## Notes and limits

* An empty target is rejected: `Path("").expanduser()` resolves to the
  working directory, so pressing Return at the prompt used to silently
  launch a directory-wide scan.
* The compiled rule cache is only reused when it is newer than every rule
  source, so editing a rule forces a recompile.
* Unreadable and missing targets are reported distinctly.
* Concurrency safety is not claimed.
