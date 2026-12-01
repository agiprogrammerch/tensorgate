# EntitySieve — Bulk Entity Extraction

**Part of TensorGate** · Developed by **Arush Shakya**

EntitySieve is TensorGate's forensic entity-extraction module. It drives
`bulk_extractor` against a file, a directory tree, or a disk/memory image,
then summarises the feature files it produced.

> **TensorGate component.** EntitySieve only runs when launched from
> TensorGate, which sets the `TENSORGATE_LAUNCHED` handshake. Running
> `entitysieve.py` directly prints
> `EntitySieve only runs under TensorGate.` and exits.

---

## Launching

From the TensorGate main menu, press:

```
e    → EntitySieve
```

---

## Prerequisites

* bulk_extractor 2.2.0 — bundled at runtime/bin/bulk_extractor, or build with build_entitysieve.sh

Install with `pip install -r requirements.txt` from the TensorGate project root. That single file covers TensorGate and every sub-project.

## Usage

Launch from TensorGate. The menu is:

```
[1] Scan file
[2] Recursive directory scan
[3] Scan forensic/memory image
[4] Build / verify engine
[5] Engine & scanner status
[6] Recent reports
[0] Return
```

`[1]`, `[2]` and `[3]` all prompt for a target path and a thread count.
The thread prompt accepts a number and falls back to the default of 2 on
malformed input, clamping to a minimum of 1.

`[4]` runs `build_entitysieve.sh` if the engine is missing.
`[5]` reports the engine version, path, and `BE_PATH` scanner location.
`[6]` lists the most recent report directories.

---

## What a scan does

1. Resolves the target and the engine.
2. Creates `reports/entitysieve/<timestamp>_<mode>/`.
3. Runs `bulk_extractor -o <report> -j <threads> [-R] <target>`.
4. Counts the non-blank lines in every feature file.
5. Writes `entitysieve_run.txt` (run metadata) and `summary.json`.
6. If a TensorGate case is active, registers the run metadata and
   summary as evidence.

The extracted feature files themselves are **not** copied into the case:
they may contain sensitive forensic data.

---

## Output

```
reports/entitysieve/<timestamp>_<mode>/
├── entitysieve_run.txt     run metadata and the exact command
├── summary.json            machine-readable summary
└── <feature files>         produced by bulk_extractor
```

---

## Notes and limits

* Non-numeric thread input no longer aborts the interface; the default is
  used and the operator is told.
* The engine must be built before scanning; menu option `[4]` does it.
* Evidence registration failures never change the scan's exit code.
* Concurrency safety is not claimed.
