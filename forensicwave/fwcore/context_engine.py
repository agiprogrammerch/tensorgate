"""
Context scoring — planning, temporal, and location indicators that elevate
the forensic significance of a transcript beyond raw keyword hits.
"""

import re
import logging
from typing import Dict, List

log = logging.getLogger(__name__)


# ── Patterns by language ────────────────────────────────────────────────────
PATTERNS = {
    "english": {
        "planning": [
            r"\b(going to|will|gonna|plan to|planning to|intend to)\b",
            r"\b(we need to|let'?s|have to|should)\b",
            r"\b(meet at|come to|be at|reach)\b",
        ],
        "temporal": [
            r"\b(tonight|tomorrow|this evening|this weekend|next week)\b",
            r"\b(at \d{1,2}(:\d{2})?\s*(am|pm)?)\b",
            r"\b(midnight|after dark|before dawn|early morning)\b",
        ],
        "location": [
            r"\b(at the|near the|behind the|in front of the|inside the)\b",
            r"\b(warehouse|alley|street corner|parking lot|bridge|underpass)\b",
        ],
        "threat": [
            r"\b(if you (tell|report|go to police|say anything))\b",
            r"\b(you (will|better)|or else|watch out|be careful)\b",
        ],
    },
    "hindi": {
        "planning": [
            r"(जाना|करना|होगा|है|प्लान|योजना)",
            r"(मिलना|आना|जाना है)",
        ],
        "temporal": [
            r"(रात|कल|आज शाम|अगले सप्ताह|आधी रात)",
            r"(\d{1,2}\s*बजे)",
        ],
        "location": [
            r"(पास|पीछे|सामने|अंदर|बाहर)",
            r"(गली|बाजार|पुल|सड़क)",
        ],
        "threat": [
            r"(अगर\s*(तुम|तू|आप)\s*(बताया|बताओ|पुलिस|रिपोर्ट))",
            r"(सबक सिखाना|देख लेना|सावधान)",
        ],
    },
    "gujarati": {
        "planning": [
            r"(જવાનું|કરવું|થશે|છે|પ્લાન|યોજના)",
            r"(મળવું|આવવું|જવું છે)",
        ],
        "temporal": [
            r"(રાત્રે|કાલે|આજે સાંજે|આગામી સપ્તાહ|મધ્યરાત્રિ)",
            r"(\d{1,2}\s*વાગ્યે)",
        ],
        "location": [
            r"(પાસે|પાછળ|સામે|અંદર|બહાર)",
            r"(શેરી|બજાર|પુલ|રસ્તો)",
        ],
        "threat": [
            r"(જો\s*(તું|તમે)\s*(કહ્યું|પોલીસ|રિપોર્ટ))",
            r"(સબક શીખવવું|જોઈ લેવું|સાવધાન)",
        ],
    },
}


class ContextEngine:
    """Scores planning, temporal, location, and threat indicators."""

    def __init__(self):
        self._compiled = {}
        for lang, cats in PATTERNS.items():
            self._compiled[lang] = {}
            for cat, pats in cats.items():
                self._compiled[lang][cat] = [re.compile(p, re.IGNORECASE) for p in pats]

    def analyze(self, text: str, language: str) -> Dict:
        if not text:
            return self._empty(language)

        lang = language.lower()
        if lang not in self._compiled:
            lang = "english"

        hits = {"planning": [], "temporal": [], "location": [], "threat": []}
        for cat, pats in self._compiled[lang].items():
            for p in pats:
                for m in p.finditer(text):
                    hits[cat].append(m.group())

        # Score: planning + temporal + threat = strong signal
        score = 0
        score += min(len(hits["planning"]), 3) * 0.20
        score += min(len(hits["temporal"]), 2) * 0.15
        score += min(len(hits["location"]), 2) * 0.10
        score += min(len(hits["threat"]), 2) * 0.25
        score = min(score, 1.0)

        if score >= 0.7:
            level = "CRITICAL"
        elif score >= 0.45:
            level = "HIGH"
        elif score >= 0.25:
            level = "MEDIUM"
        else:
            level = "LOW"

        return {
            "language": lang,
            "planning_indicators": list(dict.fromkeys(hits["planning"])),
            "temporal_indicators": list(dict.fromkeys(hits["temporal"])),
            "location_indicators": list(dict.fromkeys(hits["location"])),
            "threat_indicators": list(dict.fromkeys(hits["threat"])),
            "context_score": round(score, 3),
            "context_level": level,
        }

    @staticmethod
    def _empty(language: str) -> Dict:
        return {
            "language": language,
            "planning_indicators": [],
            "temporal_indicators": [],
            "location_indicators": [],
            "threat_indicators": [],
            "context_score": 0.0,
            "context_level": "LOW",
        }
