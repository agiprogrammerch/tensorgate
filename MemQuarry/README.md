# MemQuarry — Volatile Memory Acquisition & Analysis

**Part of TensorGate** · Developed by **Arush Shakya**

MemQuarry is TensorGate's memory-forensics module. It builds and loads a
kernel module that captures volatile memory to disk, then drives
Volatility 3 against the resulting image.

> **TensorGate component.** MemQuarry only runs when launched from
> TensorGate, which sets the `TENSORGATE_LAUNCHED` handshake. Running
> `memquarry.py` directly prints
> `MemQuarry only runs under TensorGate.` and exits.

---

## Launching

From the TensorGate main menu, press:

```
l    → MemQuarry
```

---

## Prerequisites

* root — to load the kernel module
* kernel headers and make — to build the module
* insmod — kmod
* Volatility 3 — set MEMQUARRY_VOLATILITY=/path/to/vol

Install with `pip install -r requirements.txt` from the TensorGate project root. That single file covers TensorGate and every sub-project.

## Usage

Launch from TensorGate. The menu is:

```
[1] Build kernel module for current kernel
[2] Acquire volatile memory
[3] Module / analysis status
[4] Analyze memory image
[0] Return to TensorGate
```

### Acquiring memory (`[2]`)

1. Prompts for the output file, defaulting to a timestamped path.
2. Asks for the format:

| Choice | Format                                     |
|--------|--------------------------------------------|
| `1`    | `lime` — recommended for forensic analysis |
| `2`    | `padded`                                   |
| `3`    | `raw`                                      |

3. Optionally asks for a digest algorithm and zlib compression.
4. Loads the module with `insmod memquarry.ko path=… format=…`
5. Pulls the resulting image and unloads the module.

An existing output file is never overwritten — the run aborts instead.

### Analysing an image (`[4]`)

Selects an acquired image, then runs Volatility 3 plugins against it,
streaming output to both the terminal and a saved file.

---

## Output

* **Acquired images** are written to the path chosen at acquisition.
* **Analysis output** is written under `reports/memquarry/`, one directory
  per image, named after the plugin that produced it.

When a TensorGate case is active, each non-empty analysis result is
registered as evidence under the `memory_analysis` category.

---

## Notes and limits

* The module is built for the **running** kernel; a kernel update means
  rebuilding with `[1]`.
* Memory acquisition needs a large output volume; check free space first.
* An interrupted Volatility run terminates the child process instead of
  leaking it, and closes the output file.
* Concurrency safety is not claimed.
