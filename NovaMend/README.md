# NovaMend — Data Recovery

**Part of TensorGate** · Developed by **Arush Shakya**

NovaMend is TensorGate's data-recovery entry point. It launches the
TestDisk/PhotoRec recovery applications that ship as C sources under
`src/`, wrapped in TensorGate branding.

> **TensorGate component.** NovaMend only runs when launched from
> TensorGate, which sets the `TENSORGATE_LAUNCHED` handshake. Running
> `novamend.py` directly prints
> `NovaMend only runs under TensorGate.` and exits.

---

## Launching

From the TensorGate main menu, press:

```
r    → NovaMend
```

---

## Prerequisites

* testdisk, photorec, qphotorec — build with ./configure && make

Install with `pip install -r requirements.txt` from the TensorGate project root. That single file covers TensorGate and every sub-project.

## Usage

Launch from TensorGate. The menu is:

```
[1] Disk / Partition Recovery      → testdisk
[2] File Recovery / Carving       → photorec
[3] Graphical File Recovery       → qphotorec
[0] Return to TensorGate
```

| Option | Tool        | Use it for                                                         |
|--------|-------------|--------------------------------------------------------------------|
| `[1]`  | `testdisk`  | recovering partitions, fixing partition tables, boot-sector repair |
| `[2]`  | `photorec`  | carving files from a disk or image, ignoring the filesystem        |
| `[3]`  | `qphotorec` | the Qt graphical version of PhotoRec                               |

Each tool takes over the terminal with its own interface; exit it to
return to the NovaMend menu, then `[0]` returns to TensorGate.

---

## Output

NovaMend launches the recovery tools directly. Whatever they recover is
written wherever that tool is told to write — NovaMend does not move or
copy the results.

---

## Notes and limits

* A missing binary is reported with the expected path and a build hint.
* NovaMend is a launcher: it does not reimplement recovery logic.
* The recovery tools are upstream C sources; see `src/` for their own
  documentation.
* Concurrency safety is not claimed.
