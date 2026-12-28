# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Utilitaires autonomes de normalisation, regex sensibles et écriture atomique."""

import re
from typing import Callable, Dict, List, Set
from text_anonymizer import regex_patterns as _rx
from text_anonymizer.text_ops import (
    atomic_write_text,
    normalize_any_phone,
    normalize_fr_phone,
    normalize_identifier,
    normalize_word,
)


class DocumentTextUtils:
    """Primitives de normalisation linguistique, tolérance OCR et regex."""

    MOJIBAKE_MAP: Dict[str, str] = {
        "Ã©": "é",
        "Ã¨": "è",
        "Ãª": "ê",
        "Ã«": "ë",
        "Ã ": "à",
        "Ã¢": "â",
        "Ã¤": "ä",
        "Ã®": "î",
        "Ã¯": "ï",
        "Ã´": "ô",
        "Ã¶": "ö",
        "Ã¹": "ù",
        "Ã»": "û",
        "Ã¼": "ü",
        "Ã§": "ç",
        "Ã‰": "É",
        "Ãˆ": "È",
        "ÃŠ": "Ê",
        "Ã€": "À",
        "Ã‡": "Ç",
        "â€™": "'",
        "â€œ": '"',
        "â€\x9d": '"',
        "â€“": "-",
        "â€”": "-",
        "Â ": " ",
        "Å“": "œ",
        "Å’": "Œ",
    }
    OCR_CHAR_CLASSES: Dict[str, str] = {
        "a": "[aàâä@4]",
        "e": "[eéèêë3]",
        "i": "[iîï1l!|]",
        "l": "[l1iîï|]",
        "o": "[oôö0]",
        "u": "[uùûü]",
        "c": "[cç]",
        "n": "[nm]",
        "s": "[s5$]",
        "b": "[b8]",
        "g": "[g96]",
        "t": "[t7+]",
        "z": "[z2]",
    }
    ORG_GENERIC_WORDS: Set[str] = {
        "association",
        "societe",
        "entreprise",
        "cabinet",
        "groupe",
        "agence",
        "institut",
        "fondation",
        "syndicat",
        "federation",
        "comite",
        "conseil",
        "centre",
        "service",
        "direction",
        "departement",
        "region",
        "mairie",
        "prefecture",
        "tribunal",
        "cour",
        "ministere",
        "universite",
        "ecole",
        "college",
        "lycee",
        "creche",
        "hopital",
        "clinique",
        "laboratoire",
        "pharmacie",
        "banque",
        "assurance",
        "mutuelle",
        "caisse",
        "urssaf",
        "acoss",
        "cpam",
        "caf",
        "carsat",
        "france",
        "paris",
        "lyon",
        "marseille",
        "sarl",
        "sas",
        "sa",
        "eurl",
        "sci",
        "selarl",
        "scp",
        "scm",
        "gie",
        "gip",
    }
    REGEX_EMAIL = _rx.REGEX_EMAIL
    REGEX_PHONE = _rx.REGEX_PHONE
    REGEX_SHORT_INTERNAL_PHONE = _rx.REGEX_SHORT_INTERNAL_PHONE
    REGEX_SSN = _rx.REGEX_SSN
    REGEX_SSN_OCR_GLUED = _rx.REGEX_SSN_OCR_GLUED
    REGEX_IBAN = _rx.REGEX_IBAN
    REGEX_BIC = _rx.REGEX_BIC
    REGEX_FISCAL_ID = _rx.REGEX_FISCAL_ID
    REGEX_FRANCE_TRAVAIL = _rx.REGEX_FRANCE_TRAVAIL
    REGEX_CAF_ALLOCATAIRE = _rx.REGEX_CAF_ALLOCATAIRE
    REGEX_OFFICIAL_MEDICAL_ID = _rx.REGEX_OFFICIAL_MEDICAL_ID
    REGEX_ISOLATED_12_DIGITS = _rx.REGEX_ISOLATED_12_DIGITS
    REGEX_BANK_TX_AND_CARDS = _rx.REGEX_BANK_TX_AND_CARDS
    REGEX_MEETING_IDS = _rx.REGEX_MEETING_IDS
    REGEX_LICENSE_PLATE = _rx.REGEX_LICENSE_PLATE
    REGEX_ACCESS_CODES = _rx.REGEX_ACCESS_CODES
    REGEX_ADMIN_REFS = _rx.REGEX_ADMIN_REFS
    REGEX_URL = _rx.REGEX_URL
    REGEX_GLUED_PERSON_BIRTH_DATE = _rx.REGEX_GLUED_PERSON_BIRTH_DATE
    REGEX_BIRTH_DATE = _rx.REGEX_BIRTH_DATE
    REGEX_ID_DOC_DATES = _rx.REGEX_ID_DOC_DATES
    REGEX_STREET_ADDRESS = _rx.REGEX_STREET_ADDRESS
    REGEX_POSTAL_CITY = _rx.REGEX_POSTAL_CITY
    REGEX_FACILITIES_AND_ZONES = _rx.REGEX_FACILITIES_AND_ZONES
    normalize_word: Callable[[str], str] = staticmethod(normalize_word)
    normalize_identifier: Callable[[str], str] = staticmethod(normalize_identifier)
    normalize_fr_phone: Callable[[str], str] = staticmethod(normalize_fr_phone)
    normalize_any_phone: Callable[[str], str] = staticmethod(normalize_any_phone)
    atomic_write_text: Callable[..., None] = staticmethod(atomic_write_text)

    @staticmethod
    def split_text_chunks(text: str, max_chars: int = 16384) -> List[str]:
        """Découpe un texte long en tranches aux sauts de ligne."""
        if len(text) in range(max_chars + 1):
            return [text]
        chunks: List[str] = []
        start: int = 0
        total_len: int = len(text)
        while start != total_len:
            end: int = min(total_len, start + max_chars)
            if end != total_len:
                nl_pos: int = text.rfind("\n", start + (max_chars // 2), end)
                if nl_pos > start:
                    end = nl_pos + 1
            chunks.append(text[start:end])
            start = end
        return chunks

    @classmethod
    def repair_mojibake(cls, text: str) -> str:
        """Corrige les séquences UTF-8/Latin-1 mal encodées."""
        if not text or not any(m in text for m in ("Ã", "â€", "Å", "Â ")):
            return text
        res: str = text
        for broken, fixed in cls.MOJIBAKE_MAP.items():
            if broken in res:
                res = res.replace(broken, fixed)
        return res

    @classmethod
    def char_to_ocr_regex(cls, ch: str) -> str:
        """Convertit un caractère en motif regex tolérant l'OCR."""
        if ch in {" ", "-", "'", "\u2019", "_"}:
            return r"[\s\-'\u2019_]*"
        low: str = ch.lower()
        return cls.OCR_CHAR_CLASSES.get(low, re.escape(ch))

    @classmethod
    def build_ocr_tolerant_trie_regex(cls, words: List[str]) -> str:
        """Construit un automate regex Trie tolérant aux erreurs OCR."""
        trie: Dict[str, Dict] = {}
        for w in words:
            norm: str = normalize_word(w)
            if not norm:
                continue
            node: Dict = trie
            for ch in norm:
                node = node.setdefault(ch, {})
            node["__END__"] = True

        def _render(node: Dict) -> str:
            """Sérialise récursivement un nœud Trie en motif regex."""
            has_end: bool = "__END__" in node
            keys: List[str] = sorted(k for k in node if k != "__END__")
            if not keys:
                return ""
            branches: List[str] = []
            for k in keys:
                branches.append(f"{cls.char_to_ocr_regex(k)}{_render(node[k])}")
            body: str = (
                next(iter(branches))
                if len(branches) == 1
                else f"(?:{'|'.join(branches)})"
            )
            return f"(?:{body})?" if has_end else body

        return _render(trie)
