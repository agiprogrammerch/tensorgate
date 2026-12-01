"""
Speech-to-Text via Google Speech Recognition (free web endpoint, no API key).
Falls back to Sphinx if the network is unavailable.
"""

import logging
import os
import tempfile
import time
from pathlib import Path
from typing import Dict, Optional

import speech_recognition as sr
from pydub import AudioSegment

log = logging.getLogger(__name__)

LANGUAGE_CODES = {
    "english":  "en-US",
    "hindi":    "hi-IN",
    "gujarati": "gu-IN",
}

# Languages to try in "auto" mode, in order of likelihood
AUTO_ORDER = ["english", "hindi", "gujarati"]


class SpeechEngine:
    """Google Speech-to-Text wrapper with multilingual fallback."""

    def __init__(self, default_language: str = "auto",
                 fallback_engine: str = "sphinx"):
        self.default_language = default_language
        self.fallback_engine = fallback_engine
        self.recognizer = sr.Recognizer()
        self.recognizer.energy_threshold = 300
        self.recognizer.dynamic_energy_threshold = True
        self.recognizer.pause_threshold = 0.8

    # ── Format conversion ────────────────────────────────────────────────
    def _to_wav(self, path: str) -> str:
        """Convert any supported format to 16 kHz mono WAV for SR."""
        p = Path(path)
        if p.suffix.lower() == ".wav":
            return str(p)
        try:
            audio = AudioSegment.from_file(path)
            audio = audio.set_frame_rate(16000).set_channels(1)
            tmp = tempfile.NamedTemporaryFile(suffix=".wav", delete=False)
            audio.export(tmp.name, format="wav")
            return tmp.name
        except Exception as e:
            log.error(f"Format conversion failed: {e}")
            return path

    # ── Google transcription ─────────────────────────────────────────────
    def _google_transcribe(self, wav_path: str, language_code: str) -> Optional[str]:
        try:
            with sr.AudioFile(wav_path) as source:
                self.recognizer.adjust_for_ambient_noise(source, duration=0.5)
                audio = self.recognizer.record(source)
            return self.recognizer.recognize_google(audio, language=language_code)
        except sr.UnknownValueError:
            return None
        except sr.RequestError as e:
            log.warning(f"Google Speech request error: {e}")
            return None
        except Exception as e:
            log.error(f"Google transcription error: {e}")
            return None

    # ── Sphinx fallback ──────────────────────────────────────────────────
    def _sphinx_transcribe(self, wav_path: str) -> Optional[str]:
        try:
            with sr.AudioFile(wav_path) as source:
                audio = self.recognizer.record(source)
            return self.recognizer.recognize_sphinx(audio)
        except Exception as e:
            log.debug(f"Sphinx failed: {e}")
            return None

    # ── Language detection heuristic ─────────────────────────────────────
    @staticmethod
    def _script_score(text: str, language: str) -> int:
        """Count characters belonging to the target language's script."""
        if not text:
            return 0
        if language == "gujarati":
            return sum(1 for c in text if '\u0A80' <= c <= '\u0AFF')
        if language == "hindi":
            return sum(1 for c in text if '\u0900' <= c <= '\u097F')
        # English: reward ASCII letters, penalize foreign scripts
        ascii_letters = sum(1 for c in text if c.isascii() and c.isalpha())
        foreign = sum(1 for c in text if not c.isascii() and not c.isspace())
        return ascii_letters - 5 * foreign

    # ── Main entry ───────────────────────────────────────────────────────
    def transcribe(self, audio_path: str, language: str = "auto") -> Dict:
        t0 = time.time()
        wav_path = self._to_wav(audio_path)
        temp_created = wav_path != str(audio_path)

        try:
            if language in LANGUAGE_CODES:
                langs_to_try = [(language, LANGUAGE_CODES[language])]
            else:
                langs_to_try = [(l, LANGUAGE_CODES[l]) for l in AUTO_ORDER]

            attempts = []
            for lang_name, code in langs_to_try:
                text = self._google_transcribe(wav_path, code)
                if text:
                    text = text.strip()
                    score = self._script_score(text, lang_name)
                    attempts.append({
                        "language": lang_name,
                        "code": code,
                        "text": text,
                        "score": score,
                    })
                    # If we got a strong signal (50+ correct chars), stop
                    if score > 50:
                        break

            if attempts:
                # Pick attempt with highest script score
                best = max(attempts, key=lambda a: a["score"])
                confidence = min(len(best["text"]) / 200.0, 1.0)
                return {
                    "text": best["text"],
                    "language": best["language"],
                    "confidence": round(confidence, 3),
                    "method": "Google Speech API",
                    "processing_time": time.time() - t0,
                    "attempts": [{k: v for k, v in a.items() if k != "text"} for a in attempts],
                }

            # Google failed — try Sphinx
            if self.fallback_engine == "sphinx":
                text = self._sphinx_transcribe(wav_path)
                if text:
                    return {
                        "text": text.strip(),
                        "language": "english",
                        "confidence": 0.4,
                        "method": "Sphinx (offline)",
                        "processing_time": time.time() - t0,
                        "attempts": [],
                    }

            return {
                "text": "",
                "language": language,
                "confidence": 0.0,
                "method": "failed",
                "processing_time": time.time() - t0,
                "error": "No transcription engine produced output",
            }
        finally:
            if temp_created and os.path.exists(wav_path):
                try: os.unlink(wav_path)
                except Exception: pass
