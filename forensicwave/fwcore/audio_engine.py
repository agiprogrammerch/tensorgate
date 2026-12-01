"""
Audio DSP engine — waveform, spectrogram, noise, anomalies, background events.
Pure DSP, no AI, no network.
"""

import os
import logging
import numpy as np
import librosa
import soundfile as sf
from scipy import signal
from scipy.stats import entropy as scipy_entropy
from pathlib import Path
from typing import Dict, List, Tuple

from .utils import human_size

log = logging.getLogger(__name__)

SUPPORTED_EXTS = {".wav", ".mp3", ".aac", ".flac", ".ogg", ".m4a", ".opus", ".wma"}


class AudioEngine:
    """Loads audio, computes forensic metrics."""

    def __init__(self, target_sr: int = 16000):
        self.target_sr = target_sr

    # ── Loading & metadata ───────────────────────────────────────────────
    def load(self, path: str) -> Tuple[np.ndarray, int]:
        path = str(path)
        ext = Path(path).suffix.lower()
        if ext not in SUPPORTED_EXTS:
            raise ValueError(f"Unsupported format: {ext}")

        try:
            data, sr = librosa.load(path, sr=self.target_sr, mono=True)
        except Exception:
            from pydub import AudioSegment
            seg = AudioSegment.from_file(path)
            samples = np.array(seg.get_array_of_samples(), dtype=np.float32)
            if seg.channels == 2:
                samples = samples.reshape(-1, 2).mean(axis=1)
            max_val = float(1 << (8 * seg.sample_width - 1))
            samples /= max_val
            sr = seg.frame_rate
            if sr != self.target_sr:
                data = librosa.resample(samples, orig_sr=sr, target_sr=self.target_sr)
                sr = self.target_sr
            else:
                data = samples

        if len(data) == 0:
            raise ValueError("Audio file is empty")
        return data, sr

    def metadata(self, path: str, data: np.ndarray, sr: int) -> Dict:
        ext = Path(path).suffix.lower().lstrip(".")
        duration = len(data) / sr
        return {
            "filename": os.path.basename(path),
            "filepath": os.path.abspath(path),
            "format": ext.upper(),
            "duration": float(duration),
            "sample_rate": int(sr),
            "channels": 1,
            "bit_depth": 16,
            "file_size": os.path.getsize(path),
            "file_size_human": human_size(os.path.getsize(path)),
            "peak_amplitude": float(np.max(np.abs(data))),
            "rms_amplitude": float(np.sqrt(np.mean(data ** 2))),
        }

    # ── Waveform & spectrogram ───────────────────────────────────────────
    def waveform(self, data: np.ndarray, sr: int, max_points: int = 2000) -> Dict:
        step = max(1, len(data) // max_points)
        t = np.arange(0, len(data), step) / sr
        a = data[::step]
        return {"time": t.tolist(), "amplitude": a.tolist()}

    def spectrogram(self, data: np.ndarray, sr: int) -> Dict:
        n_fft = 1024
        hop = 256
        stft = librosa.stft(data, n_fft=n_fft, hop_length=hop)
        mag_db = librosa.amplitude_to_db(np.abs(stft), ref=np.max)
        times = librosa.frames_to_time(np.arange(mag_db.shape[1]), sr=sr, hop_length=hop)
        freqs = librosa.fft_frequencies(sr=sr, n_fft=n_fft)
        return {
            "magnitude_db": mag_db.tolist(),
            "time_frames": times.tolist(),
            "frequencies": freqs.tolist(),
        }

    # ── Noise & quality ──────────────────────────────────────────────────
    def noise_analysis(self, data: np.ndarray, sr: int) -> Dict:
        rms = librosa.feature.rms(y=data, frame_length=2048, hop_length=512)[0]
        rms = np.maximum(rms, 1e-10)

        noise_floor = float(np.percentile(rms, 10))
        snr_db = float(20 * np.log10(np.mean(rms) / noise_floor))

        speech_ratio = float(np.mean(rms > np.percentile(rms, 30)))

        spec_centroid = librosa.feature.spectral_centroid(y=data, sr=sr)[0]
        spec_rolloff = librosa.feature.spectral_rolloff(y=data, sr=sr)[0]
        spec_bw = librosa.feature.spectral_bandwidth(y=data, sr=sr)[0]
        zcr = librosa.feature.zero_crossing_rate(data)[0]

        return {
            "noise_floor_db": float(20 * np.log10(noise_floor)),
            "snr_estimate_db": snr_db,
            "speech_ratio": speech_ratio,
            "dynamic_range_db": float(20 * np.log10(np.max(rms) / np.min(rms))),
            "avg_spectral_centroid": float(np.mean(spec_centroid)),
            "avg_spectral_rolloff": float(np.mean(spec_rolloff)),
            "avg_spectral_bandwidth": float(np.mean(spec_bw)),
            "avg_zero_crossing_rate": float(np.mean(zcr)),
        }

    def assess_quality(self, noise: Dict, anomalies: List[Dict], duration: float) -> str:
        score = 100
        snr = noise.get("snr_estimate_db", 0)
        if snr < 5:     score -= 40
        elif snr < 10:  score -= 25
        elif snr < 15:  score -= 12

        speech = noise.get("speech_ratio", 1.0)
        if speech < 0.2:   score -= 25
        elif speech < 0.4: score -= 12

        if duration < 1:  score -= 20
        elif duration < 3: score -= 8

        high_conf = [a for a in anomalies if a.get("confidence", 0) > 0.7]
        score -= min(25, len(high_conf) * 5)

        score = max(0, score)
        if score >= 85: return "Excellent"
        if score >= 70: return "Good"
        if score >= 50: return "Fair"
        if score >= 30: return "Poor"
        return "Critical"

    # ── Anomaly detection ────────────────────────────────────────────────
    def detect_anomalies(self, data: np.ndarray, sr: int) -> List[Dict]:
        anomalies = []
        try:
            rms = librosa.feature.rms(y=data, frame_length=2048, hop_length=512)[0]
            if len(rms) > 2:
                diffs = np.diff(rms)
                thresh = 3 * np.std(diffs) + 1e-8
                for idx in np.where(np.abs(diffs) > thresh)[0]:
                    t = float(librosa.frames_to_time(idx, sr=sr, hop_length=512))
                    anomalies.append({
                        "type": "Sudden Amplitude Change",
                        "time": t,
                        "confidence": float(min(abs(diffs[idx]) / thresh, 1.0)),
                    })
        except Exception as e:
            log.debug(f"amp-anomaly failed: {e}")

        try:
            stft = np.abs(librosa.stft(data))
            spec_ent = []
            for frame in stft.T:
                p = frame / (np.sum(frame) + 1e-12)
                spec_ent.append(float(scipy_entropy(p + 1e-12)))
            spec_ent = np.array(spec_ent)
            if len(spec_ent) > 2:
                thresh = np.mean(spec_ent) + 2 * np.std(spec_ent)
                for idx in np.where(spec_ent > thresh)[0]:
                    t = float(librosa.frames_to_time(idx, sr=sr))
                    anomalies.append({
                        "type": "Spectral Anomaly",
                        "time": t,
                        "confidence": float(min((spec_ent[idx] - np.mean(spec_ent)) / (2 * np.std(spec_ent) + 1e-8), 1.0)),
                    })
        except Exception as e:
            log.debug(f"spec-anomaly failed: {e}")

        # Clipping
        peak = float(np.max(np.abs(data)))
        if peak > 0:
            clipped = np.sum(np.abs(data) > 0.98 * peak)
            ratio = clipped / len(data)
            if ratio > 0.001:
                anomalies.append({
                    "type": "Audio Clipping",
                    "time": 0.0,
                    "confidence": float(min(ratio * 1000, 1.0)),
                })

        # High-frequency rolloff (compression artifact indicator)
        try:
            freqs = librosa.fft_frequencies(sr=sr)
            avg_mag = np.mean(np.abs(librosa.stft(data)), axis=1)
            hf_energy = float(np.sum(avg_mag[freqs > sr * 0.4]))
            total = float(np.sum(avg_mag)) + 1e-12
            if hf_energy / total < 0.01:
                anomalies.append({
                    "type": "Low High-Frequency Content (possible compression)",
                    "time": 0.0,
                    "confidence": 1.0 - (hf_energy / total) * 100,
                })
        except Exception:
            pass

        return anomalies

    # ── Background events ────────────────────────────────────────────────
    def detect_background_events(self, data: np.ndarray, sr: int) -> List[Dict]:
        events = []
        window = int(0.1 * sr)
        hop = int(0.05 * sr)
        if len(data) < window:
            return events

        try:
            # Energy
            energies = []
            for i in range(0, len(data) - window, hop):
                energies.append(np.sum(data[i:i + window] ** 2))
            energies = np.array(energies) + 1e-12

            # Broadband transient (gunshot candidate)
            thresh = np.mean(energies) + 4 * np.std(energies)
            for idx in np.where(energies > thresh)[0]:
                t = float(idx * hop / sr)
                seg = data[idx * hop: idx * hop + window]
                freqs, psd = signal.welch(seg, sr, nperseg=min(512, len(seg)))
                low = np.sum(psd[freqs < 1000])
                mid = np.sum(psd[(freqs >= 1000) & (freqs < 4000)])
                high = np.sum(psd[freqs >= 4000])
                total = low + mid + high + 1e-12
                if mid / total > 0.3 and high / total > 0.15:
                    events.append({
                        "type": "Broadband Transient (possible gunshot)",
                        "time": t,
                        "duration": 0.1,
                        "confidence": float(min(energies[idx] / thresh - 1, 1.0)),
                    })
        except Exception as e:
            log.debug(f"gunshot detect failed: {e}")

        try:
            # High-frequency burst (glass)
            sos = signal.butter(4, 2000, btype="highpass", fs=sr, output="sos")
            hf = signal.sosfilt(sos, data)
            hf_energies = []
            for i in range(0, len(hf) - window, hop):
                hf_energies.append(np.sum(hf[i:i + window] ** 2))
            hf_energies = np.array(hf_energies) + 1e-12
            thresh = np.mean(hf_energies) + 3 * np.std(hf_energies)
            for idx in np.where(hf_energies > thresh)[0]:
                t = float(idx * hop / sr)
                events.append({
                    "type": "High-Frequency Transient (possible glass break)",
                    "time": t,
                    "duration": 0.1,
                    "confidence": float(min(hf_energies[idx] / thresh - 1, 1.0)),
                })
        except Exception as e:
            log.debug(f"glass detect failed: {e}")

        # Deduplicate near-identical events
        events.sort(key=lambda e: (e["type"], e["time"]))
        deduped = []
        for ev in events:
            if deduped and deduped[-1]["type"] == ev["type"] and abs(deduped[-1]["time"] - ev["time"]) < 0.3:
                continue
            deduped.append(ev)
        return deduped[:50]

    # ── Full pipeline ────────────────────────────────────────────────────
    def analyze(self, path: str) -> Dict:
        data, sr = self.load(path)
        meta = self.metadata(path, data, sr)
        noise = self.noise_analysis(data, sr)
        anomalies = self.detect_anomalies(data, sr)
        events = self.detect_background_events(data, sr)
        quality = self.assess_quality(noise, anomalies, meta["duration"])

        return {
            "metadata": meta,
            "waveform": self.waveform(data, sr),
            "spectrogram": self.spectrogram(data, sr),
            "noise": noise,
            "anomalies": anomalies,
            "background_events": events,
            "quality": quality,
            "_raw_data": data,  # not serialized, used in-memory by caller
            "_sample_rate": sr,
        }
