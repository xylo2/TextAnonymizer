# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Compilation des motifs d'identités et résolution des correspondances."""

import re
from types import SimpleNamespace
from typing import Any, Dict, FrozenSet, List, Optional, Pattern
from text_anonymizer.lexicons import MaskerLexicons
from text_anonymizer.text_ops import normalize_word

_SURNAME_PARTICLES_UPPER: FrozenSet[str] = frozenset(
    "DE DU DES DO DOS DAS LE LA LES VAN VON DA DI BEN EL AL".split()
)
_UPPER_CITY_SURNAMES: FrozenSet[str] = frozenset(
    "PARIS LYON MARSEILLE BORDEAUX LILLE NANTES TOULOUSE "
    "STRASBOURG RENNES CAEN ROUEN HAVRE NICE".split()
)

_TITLES_P: str = (
    r"(?:Dr\.?|Dra\.?|Docteur|Doctor|Doutor|Doutora|Pr\.?|Professeur|"
    r"Professor|Professora|Me\.?|Ma[îi]tre|Mme\.?|Madame|Mrs\.?|Ms\.?|Miss|"
    r"Mlle\.?|Mademoiselle|M\.|Mr\.?|Monsieur|Sr\.?|Sra\.?|Srta\.?|Senhor|"
    r"Senhora|Famille|Family|Fam[íi]lia)"
)
_CAP_W: str = (
    r"[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇÃÕÁÍÓÚ]"
    r"(?:['\u2019][A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇÃÕÁÍÓÚ])?"
    r"[a-zéèêëàâäîïôöùûüçãõáíóú]"
    r"[A-Za-zÉÈÊËÀÂÄÎÏÔÖÙÛÜÇÃÕÁÍÓÚéèêëàâäîïôöùûüçãõáíóú'\-]*"
)
_UP_W: str = (
    r"[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇÃÕÁÍÓÚ]"
    r"(?:['\u2019][A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇÃÕÁÍÓÚ])?"
    r"[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇÃÕÁÍÓÚ\-]{1,25}"
)
_PART_P: str = (
    r"(?:(?:[Dd]e|[Dd]u|[Dd]es|[Dd]o|[Dd]os|[Dd]as|[Ll]e|[Ll]a|[Ll]es|"
    r"[Vv]an|[Vv]on|[Dd]a|[Dd]i|[Bb]en|[Ee]l|[Aa]l)[ \t]+){1,2}"
)
_SUR_P: str = rf"(?:{_PART_P})?(?:{_CAP_W}|{_UP_W})"
_ANY_SUR: str = rf"(?:{_CAP_W}|{_UP_W})"
_FIRST_OR_INI: str = rf"(?:{_CAP_W}(?:[ \t-]{_CAP_W})?|{_UP_W}|[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ]\.)"


def build_config_masker_adapter(config: Any) -> Any:
    """Construit un adaptateur léger autour de AnonymizerConfig pour le résolveur."""

    def _is_known_first_name(token: str) -> bool:
        """Vérifie si un jeton est un prénom connu dans la configuration."""
        norm: str = normalize_word(token)
        if not norm:
            return False
        if norm in config.known_first_names:
            return True
        if "-" in norm:
            parts: List[str] = [p for p in norm.split("-") if p]
            return len(parts) > 1 and next(iter(parts)) in config.known_first_names
        return False

    return SimpleNamespace(
        config=config,
        SAFE_UPPER_WORDS=MaskerLexicons.SAFE_UPPER_WORDS,
        EXTRA_SAFE_UPPER=MaskerLexicons.EXTRA_SAFE_UPPER,
        VERBS_AND_PRONOUNS_FOLLOWING_FIRSTNAME=(
            MaskerLexicons.VERBS_AND_PRONOUNS_FOLLOWING_FIRSTNAME
        ),
        rules=SimpleNamespace(auto_surnames={}),
        _is_known_first_name=_is_known_first_name,
    )


def build_identity_regexes() -> Dict[str, Pattern[str]]:
    """Compile les expressions régulières de détection de personnes."""
    return {
        "tfl": re.compile(
            rf"\b({_TITLES_P})[ \t]+({_CAP_W}(?:[ \t]+{_CAP_W})?)"
            rf"[ \t]+({_SUR_P})\b"
        ),
        "tl": re.compile(rf"\b({_TITLES_P})[ \t]+({_SUR_P})\b"),
        "fdu": re.compile(
            rf"\b({_CAP_W}(?:[ \t]+{_CAP_W})?)[ \t]+({_UP_W})[ \t]+({_UP_W})\b"
        ),
        "fl": re.compile(
            rf"(?<![A-Za-zÀ-ÿ])(?:({_CAP_W}[ \t]+{_CAP_W})[ \t]+({_ANY_SUR})|"
            rf"({_CAP_W})[ \t]+({_ANY_SUR})|({_CAP_W})_({_ANY_SUR}))(?![A-Za-zÀ-ÿ])"
        ),
        "lf": re.compile(
            rf"(?<![A-Za-zÀ-ÿ])({_UP_W}(?:[ \t]+{_UP_W}){{0,2}})"
            rf"(?:,[ \t]*|[ \t_]+)({_FIRST_OR_INI})(?![A-Za-zÀ-ÿ])"
        ),
        "ini": re.compile(rf"\b([A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ])\.[ \t]*({_UP_W}|{_CAP_W})\b"),
    }


def format_surname_initials(last_name: str) -> str:
    """Formate les initiales d'un nom composé ou à apostrophe."""
    parts: List[str] = [p for p in re.split(r"[\s-]+", last_name.strip()) if p]
    initials: List[str] = []
    ap_rx = r"^([A-Za-zÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ])(['\u2019])([A-Za-zÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ])"
    for part in parts:
        m_ap = re.match(ap_rx, part)
        if m_ap:
            g1, g2, g3 = m_ap.group(1), m_ap.group(2), m_ap.group(3)
            initials.append(f"{g1.upper()}{g2}{g3.upper()}.")
        else:
            initials.append(f"{part[:1].upper()}.")
    return " ".join(initials)


def is_blocked_surname(
    masker: Any,
    token: str,
    check_common: bool = False,
    allow_upper_collision: bool = False,
) -> bool:
    """Indique si un nom candidat est protégé contre le masquage."""
    nl: str = normalize_word(token)
    up_nl: str = nl.upper()
    colls = masker.config.surname_collisions
    is_up_token: bool = allow_upper_collision and token.isupper()
    is_safe_up: bool = up_nl in masker.SAFE_UPPER_WORDS and not (
        is_up_token and up_nl in _UPPER_CITY_SURNAMES
    )
    is_up_coll: bool = is_up_token and nl in colls
    in_extra: bool = up_nl in masker.EXTRA_SAFE_UPPER and not is_up_coll
    is_coll: bool = nl in colls and not is_up_coll
    is_loc: bool = nl in masker.config.masked_locations and not is_up_token
    is_first: bool = masker._is_known_first_name(token) and not is_up_token
    return (
        is_safe_up
        or in_extra
        or nl in masker.config.excluded_words
        or is_coll
        or is_loc
        or is_first
        or (check_common and nl in MaskerLexicons.COMMON_WORD_COLLISIONS)
    )


def format_title_first_last(masker: Any, match: re.Match) -> Optional[str]:
    """Formate une correspondance Civilité + Prénom(s) + Nom."""
    title, firsts, last = match.group(1), match.group(2), match.group(3)
    f_toks: List[str] = [t for t in re.split(r"[\s-]+", firsts) if t]
    last_n: str = normalize_word(next(reversed(last.split())))
    blocked = masker.SAFE_UPPER_WORDS | masker.EXTRA_SAFE_UPPER
    if (
        not f_toks
        or not masker._is_known_first_name(next(iter(f_toks)))
        or last_n.upper() in blocked
        or last_n in masker.config.excluded_words
    ):
        return None
    l_init: str = format_surname_initials(last)
    if len(f_toks) >= 2 and " " in firsts:
        mid: str = " ".join(f"{p[:1].upper()}." for p in f_toks[1:])
        return f"{title} {next(iter(f_toks))} {mid} {l_init}"
    return f"{title} {firsts} {l_init}"


def format_first_last_pair(masker: Any, match: re.Match) -> Optional[str]:
    """Formate une correspondance Prénom(s) + Nom."""
    firsts: str = match.group(1) or match.group(3) or match.group(5) or ""
    last: str = match.group(2) or match.group(4) or match.group(6) or ""
    sep: str = "_" if "_" in match.group(0) else " "
    core_l: str = next(reversed(last.split()))
    verbs = masker.VERBS_AND_PRONOUNS_FOLLOWING_FIRSTNAME
    if (
        is_blocked_surname(masker, core_l, allow_upper_collision=True)
        or normalize_word(core_l) in verbs
    ):
        return None
    l_init: str = format_surname_initials(last)
    if " " in firsts and len(firsts.split(" ")) == 2:
        p1, p2 = firsts.split(" ")
        auto_s = masker.rules.auto_surnames
        if masker._is_known_first_name(p2) or (
            masker._is_known_first_name(p1)
            and normalize_word(p2) not in auto_s
            and not p2.isupper()
        ):
            return f"{p1} {p2} {l_init}"
    if masker._is_known_first_name(firsts):
        return f"{firsts}{sep}{l_init}"
    return None


def _is_valid_compound_upper_surname(masker: Any, last_toks: List[str]) -> bool:
    """Valide une suite de mots majuscules constituant un nom composé."""
    if not last_toks:
        return False
    core_toks: List[str] = [
        t
        for idx, t in enumerate(last_toks)
        if idx == len(last_toks) - 1 or t.upper() not in _SURNAME_PARTICLES_UPPER
    ]
    return all(
        not is_blocked_surname(masker, tok, allow_upper_collision=True)
        for tok in core_toks
    )


def _format_last_first_pair(masker: Any, match: re.Match) -> Optional[str]:
    """Formate une correspondance NOM(S) + Prénom(s) ou Initiale."""
    last_u, first = match.group(1), match.group(2)
    sep: str = "_" if "_" in match.group(0) else " "
    last_toks: List[str] = [t for t in last_u.split() if t]
    is_ini: bool = len(first.strip()) == 2 and first.strip().endswith(".")
    f_toks: List[str] = [t for t in re.split(r"[\s-]+", first) if t]
    f_first: str = next(iter(f_toks), first)
    if not last_toks or (not is_ini and not masker._is_known_first_name(f_first)):
        return None
    if not _is_valid_compound_upper_surname(masker, last_toks):
        return None
    if len(f_toks) >= 2 and " " in first:
        mid: str = " ".join(f"{p[:1].upper()}." for p in f_toks[1:])
        return f"{f_first} {mid} {format_surname_initials(last_u)}"
    first_fmt: str = (
        first.upper()
        if is_ini
        else (f"{first[:1].upper()}{first[1:].lower()}" if first.isupper() else first)
    )
    return f"{first_fmt}{sep}{format_surname_initials(last_u)}"


def resolve_identity_match(masker: Any, match: re.Match, kind: str) -> Optional[str]:
    """Résout une correspondance regex d'identité selon sa catégorie."""
    if kind == "tfl":
        return format_title_first_last(masker, match)
    if kind == "fl":
        return format_first_last_pair(masker, match)
    if kind == "lf":
        return _format_last_first_pair(masker, match)
    if kind == "tl":
        title, last = match.group(1), match.group(2)
        if not is_blocked_surname(masker, next(reversed(last.split()))):
            return f"{title} {format_surname_initials(last)}"
    elif kind == "fdu":
        first, l1, l2 = match.group(1), match.group(2), match.group(3)
        f_toks: List[str] = [t for t in first.split() if t]
        if (
            masker._is_known_first_name(first)
            and not is_blocked_surname(masker, l1, allow_upper_collision=True)
            and not is_blocked_surname(masker, l2, allow_upper_collision=True)
        ):
            f_fmt: str = (
                f"{f_toks[0]} {' '.join(f'{p[:1].upper()}.' for p in f_toks[1:])}"
                if len(f_toks) >= 2
                else first
            )
            return f"{f_fmt} {l1[:1].upper()}. {l2[:1].upper()}."
    elif kind == "ini":
        ini, last = match.group(1), match.group(2)
        if not is_blocked_surname(masker, last, check_common=True):
            return f"{ini}. {format_surname_initials(last)}"
    return None
