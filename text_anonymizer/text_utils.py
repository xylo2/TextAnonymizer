# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Utilitaires autonomes de normalisation, regex sensibles et écriture atomique."""

import re
from typing import Dict, List, Set


class DocumentTextUtils:
    """Primitives de normalisation linguistique, tolérance OCR et regex."""

    MOJIBAKE_MAP: Dict[str, str] = {
        "Ã©": "é", "Ã¨": "è", "Ãª": "ê", "Ã«": "ë",
        "Ã ": "à", "Ã¢": "â", "Ã¤": "ä", "Ã®": "î", "Ã¯": "ï",
        "Ã´": "ô", "Ã¶": "ö", "Ã¹": "ù", "Ã»": "û", "Ã¼": "ü",
        "Ã§": "ç", "Ã‰": "É", "Ãˆ": "È", "ÃŠ": "Ê",
        "Ã€": "À", "Ã‡": "Ç", "â€™": "'", "â€œ": '"',
        "â€\x9d": '"', "â€“": "-", "â€”": "-", "Â ": " ",
        "Å“": "œ", "Å’": "Œ",
    }
    OCR_CHAR_CLASSES: Dict[str, str] = {
        "a": "[aàâä@4]", "e": "[eéèêë3]", "i": "[iîï1l!|]",
        "l": "[l1iîï|]", "o": "[oôö0]", "u": "[uùûü]",
        "c": "[cç]", "n": "[nm]", "s": "[s5$]", "b": "[b8]",
        "g": "[g96]", "t": "[t7+]", "z": "[z2]",
    }
    ORG_GENERIC_WORDS: Set[str] = {
        "association", "societe", "entreprise", "cabinet", "groupe",
        "agence", "institut", "fondation", "syndicat", "federation",
        "comite", "conseil", "centre", "service", "direction", "departement",
        "region", "mairie", "prefecture", "tribunal", "cour", "ministere",
        "universite", "ecole", "college", "lycee", "creche", "hopital",
        "clinique", "laboratoire", "pharmacie", "banque", "assurance",
        "mutuelle", "caisse", "urssaf", "acoss", "cpam", "caf", "carsat",
        "france", "paris", "lyon", "marseille", "sarl", "sas",
        "sa", "eurl", "sci", "selarl", "scp", "scm", "gie", "gip",
    }
    REGEX_EMAIL = re.compile(
        r"(?<!\d:)(?<![A-Za-z0-9._%+\-])"
        r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
    )
    REGEX_PHONE = re.compile(
        r"(?<![\d.])(?:"
        r"(?:\+33|0033)\s*[1-9](?:[\s.\-/,]*\d){8}"
        r"|0\s*[1-9](?:[\s.\-/,]*\d){8}"
        r"|(?:\+|00)(?!33\b)[1-9]\d{0,2}(?:[\s.\-()/,]*\d){6,12}"
        r")(?!(?:\s*\d))"
    )
    REGEX_SSN = re.compile(
        r"(?<![0-9])(?:1|2)\s*\d{2}\s*(?:0[1-9]|1[0-2]|[2-9]\d)\s*"
        r"(?:\d{2}|2[AB])\s*\d{3}\s*\d{3}(?:\s*\d{2})?(?![0-9])",
        re.IGNORECASE,
    )
    REGEX_SSN_OCR_GLUED = re.compile(r"(?<![0-9])\d{12}(?:\d{2})?(?![0-9])")
    REGEX_IBAN = re.compile(
        r"\b[A-Z]{2}\d{2}(?:[\s\-]?[A-Z0-9]{4}){3,7}(?:[\s\-]?[A-Z0-9]{1,3})?\b"
    )
    REGEX_BIC = re.compile(
        r"\b(?:BIC|SWIFT)\s*[:\-]?\s*[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}"
        r"(?:[A-Z0-9]{3})?\b",
        re.IGNORECASE,
    )
    REGEX_FISCAL_ID = re.compile(
        r"(?i)(?:num[ée]ro\s+fiscal|n[°o]\s*fiscal|identifiant\s+fiscal|spi)"
        r"\s*[:\-]?\s*\d{13}\b"
    )
    REGEX_FRANCE_TRAVAIL = re.compile(
        r"(?i)(?:identifiant|n[°o]|allocataire)\s*"
        r"(?:p[ôo]le\s*emploi|france\s*travail)\s*[:\-]?\s*\d{7}[A-Z]\b"
    )
    REGEX_CAF_ALLOCATAIRE = re.compile(
        r"(?i)(?:allocataire|n[°o]\s*caf|dossier\s*caf)\s*[:\-]?\s*\d{7,8}\b"
    )
    REGEX_OFFICIAL_MEDICAL_ID = re.compile(
        r"(?i)(?:cni|carte\s*nationale|passeport|permis\s*de\s*conduire|"
        r"titre(?:\s*de\s*s[ée]jour)?|rpps|adeli|finess)"
        r"\s*[:\-n°o\s]*[A-Z0-9]{8,15}\b"
    )
    REGEX_ISOLATED_12_DIGITS = re.compile(
        r"(?<![0-9A-Za-z/.\-])\d{12}(?![0-9A-Za-z/.\-])"
    )
    REGEX_BANK_TX_AND_CARDS = re.compile(
        r"(?i)(?:carte\s*(?:bancaire|cb|visa|mastercard)?|op[ée]ration|"
        r"transaction|mandat\s*sepa|rum)\s*[:\-n°o\s]*"
        r"(?:\*{4,}\d{4}|[A-Z0-9*]{6,24})\b"
    )
    REGEX_MEETING_IDS = re.compile(
        r"(?i)(?:(?:id\s*(?:de\s*)?r[ée]union|meeting\s*id|visio|zoom|teams)"
        r"\s*[:\-]?\s*\d{3}[\s\-]?\d{3,4}[\s\-]?\d{3,4}|"
        r"(?:code\s*secret|passcode)\s*[:\-]?\s*[A-Za-z0-9]{4,12})\b"
    )
    REGEX_LICENSE_PLATE = re.compile(
        r"\b(?:[A-Z]{2}[\s\-]?\d{3}[\s\-]?[A-Z]{2}|"
        r"\d{1,4}[\s\-]?[A-Z]{2,3}[\s\-]?\d{2})\b"
    )
    REGEX_ACCESS_CODES = re.compile(
        r"(?i)(?:code\s*(?:d['’]acc[èe]s|pin|digicode|porte|interphone|wifi)|"
        r"digicode|mot\s*de\s*passe|mdp)\s*[:\-]?\s*[A-Za-z0-9*#+\-]{3,16}\b"
    )
    REGEX_ADMIN_REFS = re.compile(
        r"(?i)(?:r[ée]f[ée]rence|r[ée]f\.?|dossier|sinistre|contrat|police|"
        r"adh[ée]rent|immatriculation|siret|siren|commande|affaire\s*rg)"
        r"\s*[:\-n°o\s]*(?=[A-Z0-9\-/]{0,20}\d)[A-Z0-9\-/]{4,24}\b"
    )
    REGEX_URL = re.compile(
        r"https?://[^\s<>\"'\)\]]+|www\.[^\s<>\"'\)\]]+", re.IGNORECASE
    )
    REGEX_GLUED_PERSON_BIRTH_DATE = re.compile(
        r"(?i)((?:datedenaiss|ddn|n[ée]e?\s*le|naissance)\s*[:\-]?\s*)"
        r"(?:(?:0?[1-9]|[12]\d|3[01])(?:0?[1-9]|1[0-2])(?:19|20)\d{2}|"
        r"(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0?[1-9]|[12]\d|3[01]))\b"
    )
    REGEX_BIRTH_DATE = re.compile(
        r"(?i)(n[ée]e?\s*le\s*|date\s*de\s*naissance\s*[:\-]?\s*|ddn\s*[:\-]?\s*|"
        r"born\s+on\s+|date\s+of\s+birth\s*[:\-]?\s*|nascid[oa]\s+em\s+|"
        r"data\s+de\s+nascimento\s*[:\-]?\s*)"
        r"(?:(?:0?[1-9]|[12]\d|3[01])[/.\-](?:0?[1-9]|1[0-2])[/.\-]|"
        r"(?:0?[1-9]|[12]\d|3[01])(?:er)?\s+"
        r"(?:janvier|f[ée]vrier|mars|avril|mai|juin|juillet|ao[ûu]t|"
        r"septembre|octobre|novembre|d[ée]cembre)\s+)((?:19|20)\d{2})"
    )
    REGEX_ID_DOC_DATES = re.compile(
        r"(?i)((?:d[ée]livr[ée]e?\s+le|valable\s+jusqu['’]au|"
        r"expir(?:e|ation)\s+le)\s*[:\-]?\s*)"
        r"(?:0?[1-9]|[12]\d|3[01])[/.\-](?:0?[1-9]|1[0-2])[/.\-](?:19|20)\d{2}\b"
    )
    _STREET_TYPE: str = (
        r"(?:[Rr]ue|[Rr]ua|[Aa]venue|[Aa]venida|[Aa][Vv]\.|[Bb]oulevard|[Bb][Dd]\.|"
        r"[Aa]ll[ée]e|[Ii]mpasse|[Pp]lace|[Pp]ra[çc]a|[Pp][Ll]\.|[Cc]hemin|"
        r"[Rr]oute|[Rr][Tt][Ee]\.|[Ss]quare|[Qq]uai|[Pp]assage|[Cc]ours|"
        r"[Vv]oie|[Ss]entier|[Ff]aubourg|[Tt]ravessa|[Aa]lameda|[Ss]treet|"
        r"[Ss][Tt]\.|[Rr]oad|[Rr][Dd]\.|[Ll]ane|[Ll][Nn]\.|[Dd]rive|[Dd][Rr]\.)"
    )
    _STREET_WORD: str = (
        r"(?:de|du|des|do|dos|das|d['’]|da|la|le|les|l['’]|"
        r"[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇÃÕÁÍÓÚ]"
        r"[A-Za-zÉÈÊËÀÂÄÎÏÔÖÙÛÜÇÃÕÁÍÓÚéèêëàâäîïôöùûüçãõáíóú'\-]{1,28})"
    )
    REGEX_STREET_ADDRESS = re.compile(
        rf"(?:\b\d{{1,4}}(?:\s*(?:bis|ter|quater|[A-Za-z]))?\s*,?\s*{_STREET_TYPE}"
        rf"(?:[ \t]+{_STREET_WORD}){{1,6}}|"
        r"(?<!\best\s)(?<!\bsont\s)(?<!\bétait\s)"
        rf"\b{_STREET_TYPE}(?:[ \t]+{_STREET_WORD}){{1,6}}|"
        r"\b(?:[Rr]ue|[Aa]venue|[Bb]oulevard|[Aa]ll[ée]e|[Ii]mpasse|"
        r"[Cc]hemin|[Rr]oute)(?:de|du|des|d['’]|da|la|le|les|l['’]){0,2}"
        r"[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ]"
        r"[A-Za-zÉÈÊËÀÂÄÎÏÔÖÙÛÜÇéèêëàâäîïôöùûüç'\-]{2,28}\b)"
    )
    REGEX_POSTAL_CITY = re.compile(
        r"\b(?:0[1-9]|[1-8]\d|9[0-5]|97[1-6])\d{3}[ \t]+[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ]"
        r"[A-Za-zÉÈÊËÀÂÄÎÏÔÖÙÛÜÇéèêëàâäîïôöùûüç'\-]{1,28}"
        r"(?:[\s\-][A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ]"
        r"[A-Za-zÉÈÊËÀÂÄÎÏÔÖÙÛÜÇéèêëàâäîïôöùûüç'\-]{1,28}){0,3}\b"
    )
    REGEX_FACILITIES_AND_ZONES = re.compile(
        r"\b(?:CHU|CHR|EHPAD|IME|SESSAD|CAMSP|CMP|CATTP|PMI|CAF|CPAM|MDPH|"
        r"Gare|Clinique|H[ôo]pital)(?:[ \t]+(?:de|du|des|d['’]|la|le|les|l['’]|"
        r"[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ]"
        r"[A-Za-zÉÈÊËÀÂÄÎÏÔÖÙÛÜÇéèêëàâäîïôöùûüç'\-]{1,28})){1,5}\b"
    )
    @staticmethod
    def split_text_chunks(text: str, max_chars: int = 16384) -> List[str]:
        """Découpe un texte long en tranches aux sauts de ligne sans couper les lignes."""
        if len(text) <= max_chars:
            return [text]
        chunks: List[str] = []
        start: int = 0
        total_len: int = len(text)
        while start < total_len:
            end: int = min(total_len, start + max_chars)
            if end < total_len:
                nl_pos: int = text.rfind("\n", start + (max_chars // 2), end)
                if nl_pos > start:
                    end = nl_pos + 1
            chunks.append(text[start:end])
            start = end
        return chunks

    @classmethod
    def repair_mojibake(cls, text: str) -> str:
        """Corrige les séquences UTF-8/Latin-1 mal encodées."""
        if not text or not any(marker in text for marker in ("Ã", "â€", "Å", "Â ")):
            return text
        res: str = text
        for broken, fixed in cls.MOJIBAKE_MAP.items():
            if broken in res:
                res = res.replace(broken, fixed)
        return res

    @classmethod
    def char_to_ocr_regex(cls, ch: str) -> str:
        """Convertit un caractère en motif regex tolérant les confusions OCR."""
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
            branches: List[str] = [f"{cls.char_to_ocr_regex(k)}{_render(node[k])}" for k in keys]
            body: str = next(iter(branches)) if len(branches) == 1 else f"(?:{'|'.join(branches)})"
            return f"(?:{body})?" if has_end else body

        return _render(trie)


from text_anonymizer.text_ops import (  # noqa: E402
    atomic_write_text,
    normalize_any_phone,
    normalize_fr_phone,
    normalize_identifier,
    normalize_word,
)

DocumentTextUtils.normalize_word = staticmethod(normalize_word)  # type: ignore[attr-defined]
DocumentTextUtils.normalize_identifier = staticmethod(normalize_identifier)  # type: ignore[attr-defined]
DocumentTextUtils.normalize_fr_phone = staticmethod(normalize_fr_phone)  # type: ignore[attr-defined]
DocumentTextUtils.normalize_any_phone = staticmethod(normalize_any_phone)  # type: ignore[attr-defined]
DocumentTextUtils.atomic_write_text = staticmethod(atomic_write_text)  # type: ignore[attr-defined]
