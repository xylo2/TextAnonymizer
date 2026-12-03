# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Compilation des motifs d'identités et résolution des correspondances."""

import re
from typing import Dict, List, Optional, Pattern
from text_anonymizer.text_ops import normalize_word

_TITLES_P: str = (
    r"(?:Dr\.?|Dra\.?|Docteur|Doctor|Doutor|Doutora|Pr\.?|Professeur|"
    r"Professor|Professora|Me\.?|Ma[îi]tre|Mme\.?|Madame|Mrs\.?|Ms\.?|Miss|"
    r"Mlle\.?|Mademoiselle|M\.|Mr\.?|Monsieur|Sr\.?|Sra\.?|Srta\.?|Senhor|"
    r"Senhora|Famille|Family|Fam[íi]lia)"
)
_CAP_W: str = (
    r"[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇÃÕÁÍÓÚ]"
    r"[A-Za-zÉÈÊËÀÂÄÎÏÔÖÙÛÜÇÃÕÁÍÓÚéèêëàâäîïôöùûüçãõáíóú'\-]+"
)
_UP_W: str = r"[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇÃÕÁÍÓÚ]{2,25}"
_PART_P: str = (
    r"(?:(?:[Dd]e|[Dd]u|[Dd]es|[Dd]o|[Dd]os|[Dd]as|[Ll]e|[Ll]a|[Ll]es|"
    r"[Vv]an|[Vv]on|[Dd]a|[Dd]i)[ \t]+){1,2}"
)
_SUR_P: str = rf"(?:{_PART_P})?{_CAP_W}"


def build_identity_regexes() -> Dict[str, Pattern[str]]:
    """Compile les expressions régulières de détection de personnes."""
    return {
        "tfl": re.compile(
            rf"\b({_TITLES_P})[ \t]+({_CAP_W}(?:[ \t]+{_CAP_W})?)[ \t]+({_SUR_P})\b"
        ),
        "tl": re.compile(rf"\b({_TITLES_P})[ \t]+({_SUR_P})\b"),
        "fdu": re.compile(rf"\b({_CAP_W})[ \t]+({_UP_W})[ \t]+({_UP_W})\b"),
        "fl": re.compile(
            rf"(?<![A-Za-zÀ-ÿ])(?:({_CAP_W}[ \t]+{_CAP_W})[ \t]+({_CAP_W})|"
            rf"({_CAP_W})[ \t]+({_CAP_W})|({_CAP_W})_({_CAP_W}))(?![A-Za-zÀ-ÿ])"
        ),
        "lf": re.compile(
            rf"(?<![A-Za-zÀ-ÿ])({_UP_W}(?:[ \t]+(?:DE|DU|DES|LE|LA|LES|VAN|"
            rf"VON|DA|DI|[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ]{{2,25}}))*)[ \t_]+({_CAP_W})(?![A-Za-zÀ-ÿ])"
        ),
        "ini": re.compile(
            rf"\b([A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ])\.[ \t]+({_UP_W}|{_CAP_W})\b"
        ),
    }


def format_surname_initials(last_name: str) -> str:
    """Formate les initiales d'un nom composé ou à apostrophe."""
    parts: List[str] = [p for p in re.split(r"[\s\-]+", last_name.strip()) if p]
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
    masker: object,
    token: str,
    check_common: bool = False,
    allow_upper_collision: bool = False,
) -> bool:
    """Indique si un nom candidat est protégé contre le masquage."""
    nl: str = normalize_word(token)
    is_up_coll: bool = (
        allow_upper_collision
        and token.isupper()
        and nl in masker.config.surname_collisions  # type: ignore[attr-defined]
    )
    in_extra: bool = nl.upper() in masker.EXTRA_SAFE_UPPER and not is_up_coll  # type: ignore[attr-defined]
    is_coll: bool = nl in masker.config.surname_collisions and not is_up_coll  # type: ignore[attr-defined]
    return (
        nl.upper() in masker.SAFE_UPPER_WORDS  # type: ignore[attr-defined]
        or in_extra
        or nl in masker.config.excluded_words  # type: ignore[attr-defined]
        or is_coll
        or nl in masker.config.masked_locations  # type: ignore[attr-defined]
        or masker._is_known_first_name(token)  # type: ignore[attr-defined]
        or (check_common and nl in masker.rules.COMMON_WORD_COLLISIONS)  # type: ignore[attr-defined]
    )


def format_title_first_last(masker: object, match: re.Match) -> Optional[str]:
    """Formate une correspondance Civilité + Prénom(s) + Nom."""
    title, firsts, last = match.group(1), match.group(2), match.group(3)
    f_toks: List[str] = [t for t in re.split(r"[\s\-]+", firsts) if t]
    last_n: str = normalize_word(next(reversed(last.split())))
    blocked = masker.SAFE_UPPER_WORDS | masker.EXTRA_SAFE_UPPER  # type: ignore[attr-defined]
    if (
        not f_toks
        or not masker._is_known_first_name(next(iter(f_toks)))  # type: ignore[attr-defined]
        or last_n.upper() in blocked
        or last_n in masker.config.excluded_words  # type: ignore[attr-defined]
    ):
        return None
    l_init: str = format_surname_initials(last)
    if len(f_toks) >= 2 and " " in firsts:
        mid: str = " ".join(f"{p[:1].upper()}." for p in f_toks[1:])
        return f"{title} {next(iter(f_toks))} {mid} {l_init}"
    return f"{title} {firsts} {l_init}"
def format_first_last_pair(masker: object, match: re.Match) -> Optional[str]:
    """Formate une correspondance Prénom(s) + Nom."""
    firsts: str = match.group(1) or match.group(3) or match.group(5) or ""
    last: str = match.group(2) or match.group(4) or match.group(6) or ""
    sep: str = "_" if "_" in match.group(0) else " "
    core_l: str = next(reversed(last.split()))
    if (
        is_blocked_surname(masker, core_l, allow_upper_collision=True)
        or normalize_word(core_l) in masker.VERBS_AND_PRONOUNS_FOLLOWING_FIRSTNAME  # type: ignore[attr-defined]
    ):
        return None
    l_init: str = format_surname_initials(last)
    if " " in firsts and len(firsts.split(" ")) == 2:
        p1, p2 = firsts.split(" ")
        if masker._is_known_first_name(p2) or (  # type: ignore[attr-defined]
            masker._is_known_first_name(p1)  # type: ignore[attr-defined]
            and normalize_word(p2) not in masker.rules.auto_surnames  # type: ignore[attr-defined]
            and not p2.isupper()
        ):
            return f"{p1} {p2} {l_init}"
    if masker._is_known_first_name(firsts):  # type: ignore[attr-defined]
        return f"{firsts}{sep}{l_init}"
    return None


def resolve_identity_match(
    masker: object, match: re.Match, kind: str
) -> Optional[str]:
    """Résout une correspondance regex d'identité selon sa catégorie."""
    if kind == "tfl":
        return format_title_first_last(masker, match)
    if kind == "fl":
        return format_first_last_pair(masker, match)
    if kind == "tl":
        title, last = match.group(1), match.group(2)
        if not is_blocked_surname(masker, next(reversed(last.split()))):
            return f"{title} {format_surname_initials(last)}"
    elif kind == "fdu":
        first, l1, l2 = match.group(1), match.group(2), match.group(3)
        if (
            masker._is_known_first_name(first)  # type: ignore[attr-defined]
            and not is_blocked_surname(masker, l1)
            and not is_blocked_surname(masker, l2)
        ):
            return f"{first} {l1[:1].upper()}. {l2[:1].upper()}."
    elif kind == "lf":
        last_u, first = match.group(1), match.group(2)
        sep: str = "_" if "_" in match.group(0) else " "
        f_tok: str = next(iter(last_u.split()))
        f_first: str = next(iter(re.split(r"[\s\-]+", first)), first)
        if not is_blocked_surname(masker, f_tok) and masker._is_known_first_name(f_first):  # type: ignore[attr-defined]
            return f"{first}{sep}{f_tok[:1].upper()}."
    elif kind == "ini":
        ini, last = match.group(1), match.group(2)
        if not is_blocked_surname(masker, last, check_common=True):
            return f"{ini}. {format_surname_initials(last)}"
    return None
