"""
Multilingual crime keyword detection with precompiled regex.
Language support: English, Hindi, Gujarati.
"""

import re
import logging
from typing import Dict, List

log = logging.getLogger(__name__)


# ── Severity per category ───────────────────────────────────────────────────
SEVERITY = {
    "violence":        "CRITICAL",
    "weapons":         "CRITICAL",
    "terrorism":       "CRITICAL",
    "threats":         "HIGH",
    "kidnapping":      "HIGH",
    "drugs":           "MEDIUM",
    "theft":           "MEDIUM",
    "fraud":           "MEDIUM",
    "organized_crime": "HIGH",
    "general_crime":   "LOW",
}

# ── Keyword database ────────────────────────────────────────────────────────
KEYWORDS = {
    "english": {
        "violence": ["murder", "kill", "killing", "homicide", "assassinate",
                     "shoot", "shooting", "stab", "stabbing", "attack", "assault",
                     "beat", "torture", "violence", "violent", "brutal", "slaughter"],
        "weapons": ["gun", "pistol", "revolver", "rifle", "shotgun", "knife",
                    "blade", "sword", "dagger", "bomb", "explosive", "grenade",
                    "ammunition", "bullet", "detonator", "weapon"],
        "threats": ["threat", "threaten", "intimidate", "blackmail", "extort",
                    "coerce", "revenge", "retaliate", "avenge", "punish"],
        "drugs": ["cocaine", "heroin", "marijuana", "cannabis", "meth",
                  "amphetamine", "ecstasy", "mdma", "lsd", "opium", "narcotic",
                  "drug dealer", "trafficking", "smuggling", "cartel"],
        "theft": ["steal", "stolen", "theft", "rob", "robbery", "burglar",
                  "burglary", "heist", "pickpocket", "shoplifting", "embezzle",
                  "loot", "dacoit"],
        "kidnapping": ["kidnap", "abduct", "hostage", "ransom", "captive",
                       "prisoner", "detain", "confine"],
        "terrorism": ["terror", "terrorism", "terrorist", "jihad", "jihadi",
                      "extremist", "radical", "insurgent", "conspiracy"],
        "organized_crime": ["mafia", "cartel", "syndicate", "gang", "gangster",
                            "hitman", "contract killing", "racket", "turf war"],
        "fraud": ["fraud", "scam", "swindle", "defraud", "forgery", "counterfeit",
                  "money laundering", "ponzi"],
        "general_crime": ["crime", "criminal", "illegal", "illicit", "unlawful",
                          "outlaw", "felony"],
    },
    "hindi": {
        "violence": ["हत्या", "मारना", "मार डालना", "हत्यारा", "गोली मारना",
                     "छुरा मारना", "हमला", "मारपीट", "हिंसा", "यातना", "खून"],
        "weapons": ["बंदूक", "पिस्तौल", "राइफल", "छुरी", "चाकू", "तलवार", "बम",
                    "विस्फोटक", "हथियार", "गोली", "गोलियां", "बारूद", "जहर"],
        "threats": ["धमकी", "धमकाना", "डराना", "भय दिखाना", "ब्लैकमेल",
                    "जबरन वसूली", "दबाव", "चेतावनी", "बदला", "प्रतिशोध", "सजा"],
        "drugs": ["नशा", "ड्रग्स", "नशीला", "अफीम", "गांजा", "भांग", "कोकीन",
                  "हेरोइन", "मॉर्फिन", "तस्कर", "तस्करी", "माफिया", "ओवरडोज"],
        "theft": ["चोरी", "चोर", "डकैती", "लूट", "लुटेरा", "घरफोड़",
                  "पिकपॉकेट", "धोखाधड़ी", "ठगी", "जालसाजी", "नकली", "जाली"],
        "kidnapping": ["अपहरण", "किडनैप", "अगवा करना", "बंधक", "फिरौती",
                       "कैदी", "बंदी", "बांधना", "कैद करना"],
        "terrorism": ["आतंकवाद", "आतंकवादी", "आतंक", "बम", "विस्फोट",
                      "जिहाद", "कट्टरपंथी", "अतिवादी", "उग्रवादी", "षड्यंत्र", "साजिश"],
        "organized_crime": ["संगठित अपराध", "गैंग", "माफिया", "कार्टेल",
                            "सिंडिकेट", "बॉस", "हिटमैन", "रैकेट", "जबरन वसूली"],
        "fraud": ["धोखाधड़ी", "ठगी", "जालसाजी", "जाली", "नकली", "फर्जीवाड़ा"],
        "general_crime": ["अपराध", "अपराधी", "गैरकानूनी", "अवैध", "कानून तोड़ना"],
    },
    "gujarati": {
        "violence": ["હત્યા", "મારવું", "મારી નાખવું", "હત્યારો", "ગોળી મારવી",
                     "છરી મારવી", "હુમલો", "મારામારી", "હિંસા", "યાતના", "લોહી"],
        "weapons": ["બંદૂક", "પિસ્તોલ", "રાઈફલ", "છરી", "ચાકુ", "તલવાર", "બોમ્બ",
                    "વિસ્ફોટક", "હથિયાર", "ગોળી", "ગોળીઓ", "બારૂદ", "ઝેર"],
        "threats": ["ધમકી", "ધમકાવવું", "ડરાવવું", "ભય દર્શાવવું", "બ્લેકમેલ",
                    "જબરદસ્તી વસૂલાત", "દબાવ", "ચેતવણી", "બદલો", "પ્રતિશોધ"],
        "drugs": ["નશો", "ડ્રગ્સ", "નશીલો", "અફીણ", "ગાંજો", "ભાંગ", "કોકેઈન",
                  "હેરોઈન", "મોર્ફિન", "તસ્કર", "તસ્કરી", "માફિયા", "ઓવરડોઝ"],
        "theft": ["ચોરી", "ચોર", "ડકૈતી", "લૂંટ", "લૂંટારો", "ઘરફોડ",
                  "પિકપોકેટ", "છેતરપિંડી", "ઠગાઈ", "જાલસાજી", "નકલી", "જાલી"],
        "kidnapping": ["અપહરણ", "કિડનેપ", "અગવા કરવું", "બંધક", "ખંડણી",
                       "કેદી", "બંદી", "બાંધવું", "કેદ કરવું"],
        "terrorism": ["આતંકવાદ", "આતંકવાદી", "આતંક", "બોમ્બ", "વિસ્ફોટ",
                      "જિહાદ", "કટ્ટરપંથી", "અતિવાદી", "ઉગ્રવાદી", "ષડયંત્ર", "સાજિશ"],
        "organized_crime": ["સંગઠિત ગુનો", "ગેંગ", "માફિયા", "કાર્ટેલ",
                            "સિન્ડિકેટ", "બોસ", "હિટમેન", "રેકેટ", "જબરદસ્તી વસૂલાત"],
        "fraud": ["છેતરપિંડી", "ઠગાઈ", "જાલસાજી", "નકલી", "જાલી", "બનાવટી"],
        "general_crime": ["ગુનો", "ગુનેગાર", "ગેરકાયદેસર", "અવૈધ", "કાયદો તોડવો"],
    },
}


class KeywordEngine:
    """Detects and categorizes crime keywords."""

    def __init__(self):
        # Precompile all patterns once
        self._compiled: Dict[str, Dict[str, List[re.Pattern]]] = {}
        for lang, categories in KEYWORDS.items():
            self._compiled[lang] = {}
            for category, words in categories.items():
                patterns = []
                for w in words:
                    esc = re.escape(w)
                    if " " in w:
                        patterns.append(re.compile(rf"(?<!\w){esc}(?!\w)", re.IGNORECASE))
                    else:
                        patterns.append(re.compile(rf"\b{esc}\w*\b", re.IGNORECASE))
                self._compiled[lang][category] = patterns

    # ── Extraction of context snippet ────────────────────────────────────
    @staticmethod
    def _context(text: str, start: int, end: int, radius: int = 60) -> str:
        left = max(0, start - radius)
        right = min(len(text), end + radius)
        snippet = text[left:right].replace("\n", " ").strip()
        if left > 0:
            snippet = "…" + snippet
        if right < len(text):
            snippet = snippet + "…"
        return snippet

    # ── Detection ────────────────────────────────────────────────────────
    def detect(self, text: str, language: str) -> List[Dict]:
        if not text or not text.strip():
            return []

        lang = language.lower()
        if lang not in self._compiled:
            lang = "english"

        found = []
        seen = set()

        for category, patterns in self._compiled[lang].items():
            for pattern in patterns:
                for m in pattern.finditer(text):
                    key = (category, m.group().lower(), m.start())
                    if key in seen:
                        continue
                    seen.add(key)
                    found.append({
                        "keyword": m.group(),
                        "category": category,
                        "severity": SEVERITY.get(category, "LOW"),
                        "language": lang,
                        "position": m.start(),
                        "context": self._context(text, m.start(), m.end()),
                    })

        # Sort: CRITICAL first, then HIGH, then by position
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        found.sort(key=lambda k: (order.get(k["severity"], 4), k["position"]))
        return found

    # ── Stats ────────────────────────────────────────────────────────────
    @staticmethod
    def statistics(keywords: List[Dict]) -> Dict:
        cats, sevs = {}, {}
        for k in keywords:
            cats[k["category"]] = cats.get(k["category"], 0) + 1
            sevs[k["severity"]] = sevs.get(k["severity"], 0) + 1
        return {
            "total": len(keywords),
            "by_category": cats,
            "by_severity": sevs,
        }
