"""
NVIDIA NIM integration for forensic AI analysis.
Uses OpenAI-compatible client pointed at https://integrate.api.nvidia.com/v1.
No local models. Pure cloud calls.
"""

import json
import logging
import time
from typing import Dict, Optional

from openai import OpenAI

log = logging.getLogger(__name__)


SYSTEM_PROMPT = """You are a senior forensic audio analyst preparing an official report for law enforcement.
You receive structured analysis results from an automated pipeline. Your job is to produce a clear, actionable, and legally-aware assessment.

Rules:
- Be specific and evidence-based. Cite the actual keywords, timestamps, and signals you see.
- Do not invent details not present in the input.
- If evidence is weak, say so. If strong, say so.
- Never claim certainty that the transcript or keywords are conclusive — the tool is one input among many.
- Match the language of the input transcript where possible; otherwise reply in English."""

USER_TEMPLATE = """Analyze the following forensic audio evidence and produce a structured assessment.

=== AUDIO METADATA ===
Filename: {filename}
Duration: {duration} seconds
Quality: {quality}
SNR: {snr} dB
Speech Ratio: {speech_ratio}

=== TRANSCRIPTION ===
Language detected: {language}
Transcription method: {method}
Confidence: {confidence}

Full transcript:
\"\"\"
{transcript}
\"\"\"

=== DETECTED CRIME KEYWORDS ({keyword_count}) ===
{keyword_block}

=== CONTEXT ANALYSIS ===
Planning indicators: {planning}
Temporal indicators: {temporal}
Location indicators: {location}
Threat indicators: {threat}
Context score: {context_score} ({context_level})

=== AUDIO ANOMALIES ({anomaly_count}) ===
{anomaly_block}

=== BACKGROUND EVENTS ({event_count}) ===
{event_block}

=== YOUR TASK ===
Produce a forensic assessment with EXACTLY these five sections, using the headers verbatim:

## EXECUTIVE SUMMARY
Two to three sentences summarizing what this audio contains.

## KEY FINDINGS
A bulleted list of the most significant indicators (max 6 bullets).

## THREAT ASSESSMENT
One line, in the format: "Threat Level: CRITICAL|HIGH|MEDIUM|LOW" followed by a brief justification.

## INVESTIGATION RECOMMENDATIONS
Three to five actionable bullets for the investigator.

## LIMITATIONS
Two to three bullets noting what this analysis cannot determine.
"""


class AIEngine:
    """NVIDIA NIM forensic analyst."""

    def __init__(self, config: Dict):
        self.cfg = config.get("nvidia", {})
        self.enabled = bool(self.cfg.get("enabled", False))
        self.api_key = self.cfg.get("api_key", "")
        self.base_url = self.cfg.get("base_url", "https://integrate.api.nvidia.com/v1")
        self.model = self.cfg.get("model", "nvidia/nemotron-3-super-120b-a12b")
        self.timeout = float(self.cfg.get("timeout", 90))
        self.max_tokens = int(self.cfg.get("max_tokens", 2000))
        self.temperature = float(self.cfg.get("temperature", 0.3))

        self.client: Optional[OpenAI] = None
        if self.enabled and self.api_key:
            try:
                self.client = OpenAI(
                    base_url=self.base_url,
                    api_key=self.api_key,
                    timeout=self.timeout,
                )
                log.info(f"NVIDIA NIM client ready — model {self.model}")
            except Exception as e:
                log.error(f"NVIDIA client init failed: {e}")
                self.client = None

    # ── Prompt assembly ──────────────────────────────────────────────────
    def _format_keywords(self, keywords) -> str:
        if not keywords:
            return "(none detected)"
        lines = []
        for k in keywords[:30]:
            lines.append(f"  • [{k['severity']}] {k['keyword']} ({k['category']}) — {k['context'][:100]}")
        if len(keywords) > 30:
            lines.append(f"  … and {len(keywords) - 30} more")
        return "\n".join(lines)

    def _format_anomalies(self, anomalies) -> str:
        if not anomalies:
            return "(none)"
        return "\n".join(
            f"  • {a['type']} at {a['time']:.2f}s (confidence {a['confidence']:.2f})"
            for a in anomalies[:10]
        )

    def _format_events(self, events) -> str:
        if not events:
            return "(none)"
        return "\n".join(
            f"  • {e['type']} at {e['time']:.2f}s (confidence {e['confidence']:.2f})"
            for e in events[:10]
        )

    def _build_prompt(self, results: Dict) -> str:
        meta = results.get("metadata", {})
        noise = results.get("noise", {})
        transcript = results.get("transcription", {})
        keywords = results.get("keywords", [])
        context = results.get("context", {})

        return USER_TEMPLATE.format(
            filename=meta.get("filename", "unknown"),
            duration=f"{meta.get('duration', 0):.1f}",
            quality=results.get("quality", "unknown"),
            snr=f"{noise.get('snr_estimate_db', 0):.1f}",
            speech_ratio=f"{noise.get('speech_ratio', 0):.2f}",
            language=transcript.get("language", "unknown"),
            method=transcript.get("method", "unknown"),
            confidence=f"{transcript.get('confidence', 0):.2f}",
            transcript=(transcript.get("text") or "(no transcript available)")[:6000],
            keyword_count=len(keywords),
            keyword_block=self._format_keywords(keywords),
            planning=", ".join(context.get("planning_indicators", [])) or "(none)",
            temporal=", ".join(context.get("temporal_indicators", [])) or "(none)",
            location=", ".join(context.get("location_indicators", [])) or "(none)",
            threat=", ".join(context.get("threat_indicators", [])) or "(none)",
            context_score=f"{context.get('context_score', 0):.2f}",
            context_level=context.get("context_level", "LOW"),
            anomaly_count=len(results.get("anomalies", [])),
            anomaly_block=self._format_anomalies(results.get("anomalies", [])),
            event_count=len(results.get("background_events", [])),
            event_block=self._format_events(results.get("background_events", [])),
        )

    # ── Main call ────────────────────────────────────────────────────────
    def analyze(self, results: Dict) -> Dict:
        if not self.client:
            return self._unavailable("NVIDIA client not initialized")

        prompt = self._build_prompt(results)
        t0 = time.time()

        try:
            resp = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user",   "content": prompt},
                ],
                temperature=self.temperature,
                max_tokens=self.max_tokens,
            )
            choice = resp.choices[0].message
            content = (choice.content or "").strip()

            # Reasoning models sometimes emit reasoning_content alongside content
            reasoning = getattr(choice, "reasoning_content", None) or ""

            if not content and reasoning:
                # Fall back to reasoning text if content was empty
                content = reasoning.strip()

            return {
                "available": True,
                "model": self.model,
                "analysis": content,
                "reasoning": reasoning[:1500] if reasoning else "",
                "processing_time": time.time() - t0,
            }
        except Exception as e:
            log.error(f"NVIDIA analysis failed: {e}")
            return self._unavailable(str(e), elapsed=time.time() - t0)

    @staticmethod
    def _unavailable(reason: str, elapsed: float = 0.0) -> Dict:
        return {
            "available": False,
            "model": None,
            "analysis": f"AI analysis unavailable: {reason}",
            "reasoning": "",
            "processing_time": elapsed,
        }

    # ── Connectivity test ────────────────────────────────────────────────
    def test(self) -> Dict:
        if not self.client:
            return {"ok": False, "reason": "Client not initialized (missing key or disabled)"}
        try:
            t0 = time.time()
            resp = self.client.chat.completions.create(
                model=self.model,
                messages=[{"role": "user", "content": "Reply with the single word: OK"}],
                max_tokens=10,
            )
            text = (resp.choices[0].message.content or "").strip()
            return {
                "ok": True,
                "model": self.model,
                "reply": text,
                "latency": round(time.time() - t0, 2),
            }
        except Exception as e:
            return {"ok": False, "reason": str(e)}
