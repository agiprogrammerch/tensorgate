# ForensicWave — Audio Forensic Analyzer

**Part of TensorGate** · Developed by **Arush Shakya**

ForensicWave analyses audio recordings for investigation. It performs
signal analysis, speech transcription, keyword detection across three
languages, contextual scoring, optional AI summarisation through NVIDIA
NIM, and PDF/DOCX reporting.

> **TensorGate component.** ForensicWave only runs when launched from
> TensorGate, which sets the `TENSORGATE_LAUNCHED` handshake. Running
> `forensicwave.py` directly prints
> `ForensicWave only runs under TensorGate.` and exits.

---

## Launching

From the TensorGate main menu, press:

```
f    → ForensicWave
```

TensorGate launches ForensicWave as the invoking user so the operator's
own Python environment is used — the TensorGate process runs as root, and
root's environment lacks the audio stack.

---

## Prerequisites

* librosa, soundfile, pydub — audio loading and conversion
* SpeechRecognition — transcription
* numpy, scipy — signal processing
* reportlab, python-docx — PDF and DOCX reports
* langdetect — language detection
* openai — NVIDIA NIM client

Install with `pip install -r requirements.txt` from the TensorGate project root. That single file covers TensorGate and every sub-project.

## Configuration

Settings live in TensorGate's shared `config.json` under the
`forensicwave` key — sections `nvidia`, `speech`, `report`, and `audio`.
There is no separate ForensicWave config file, and menu `[4]` writes back
into the shared file.

---

## Usage

### Command line

```bash
forensicwave.py [-h] [-f FILE] [-l LANGUAGE] [--no-ai] [--no-report]
                [-o OUTPUT] [--pdf-only] [--docx-only]
                [-i] [--list] [--test-ai]
```

| Flag                         | Meaning                                          |
|------------------------------|--------------------------------------------------|
| `-f`, `--file FILE`          | audio file to analyse                            |
| `-l`, `--language L`         | `auto` (default), `english`, `hindi`, `gujarati` |
| `--no-ai`                    | skip NVIDIA AI analysis                          |
| `--no-report`                | skip report generation                           |
| `-o`, `--output DIR`         | override the report output directory             |
| `--pdf-only` / `--docx-only` | generate one format only                         |
| `-i`, `--interactive`        | interactive menu                                 |
| `--list`                     | list past reports                                |
| `--test-ai`                  | test NVIDIA NIM connectivity                     |

### Interactive menu

```
[1] Analyze audio file
[2] View past reports
[3] Test NVIDIA NIM connectivity
[4] Settings
```

`[4] Settings` toggles NVIDIA AI, changes the model ID, changes the API
key, and changes the output directory. Every change is written to
TensorGate's shared `config.json`.

> ## NVIDIA API key required
>
> ForensicWave's AI analysis calls NVIDIA NIM, which needs an API key.
> **Set your NVIDIA API key in `forensicwave.py` before using the AI
> features.** Without it, AI analysis is skipped and the run completes
> with the remaining stages.
>
> Use menu `[3] Test NVIDIA NIM connectivity` to confirm the key works,
> or `--test-ai` on the command line.

---

## Pipeline

1. **Audio analysis** — load, resample, spectrogram, RMS, spectral
   centroid/rolloff/bandwidth.
2. **Transcription** — Google engine with a Sphinx fallback.
3. **Keyword detection** — English, Hindi, and Gujarati crime-category
   keywords, deduplicated and ranked by severity.
4. **Context scoring** — planning, temporal, location, and threat
   indicators mapped to a 0–1 score.
5. **AI analysis** — optional, through NVIDIA NIM.
6. **Report** — PDF or DOCX.

---

## Output

Reports are written to the configured `report.output_dir`
(`reports/audio_forensic/` by default), one file per analysis.

---

## Verified behaviour

Run against the bundled `test.mp3` (1.81 s, 16 kHz):

* Audio analysis reports duration, format, SNR and speech ratio.
* Transcription goes through Google Speech and returns text plus a
  confidence score.
* Keyword detection covers English, Hindi and Gujarati crime categories.
* Context scoring yields a 0--1 score and a LOW/MEDIUM/HIGH/CRITICAL level.
* PDF and DOCX reports are both written to the output directory.

`--test-ai` reports NVIDIA NIM connectivity and degrades gracefully when
the endpoint is unreachable.

## Notes and limits

* The desktop GUI was removed; ForensicWave is command-line only.
* Requires the audio stack listed above; without it the module cannot be
  imported.
* Transcript quality depends on the recording; confidence is reported so a
  weak transcript is not mistaken for a good one.
* Concurrency safety is not claimed.
