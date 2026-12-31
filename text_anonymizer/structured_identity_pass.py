# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Masquage des identités dans les tableaux, JSON et en-têtes d'organisation."""

import re
from typing import Any, List
from text_anonymizer.identity_matcher import (
    format_surname_initials,
    is_blocked_surname,
)

_UP_TOK: str = (
    r"[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇÃÕÁÍÓÚ]"
    r"(?:['\u2019][A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇÃÕÁÍÓÚ])?"
    r"[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇÃÕÁÍÓÚ\-]{1,25}"
)
_ANY_FIRST: str = (
    r"[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇÃÕÁÍÓÚ]"
    r"[A-Za-zÉÈÊËÀÂÄÎÏÔÖÙÛÜÇÃÕÁÍÓÚéèêëàâäîïôöùûüçãõáíóú'\-]{1,25}"
)
_ORG_PARENS_RX = re.compile(
    rf"(?<![A-Za-zÀ-ÿ])(@?)({_UP_TOK}(?:[ \t]+{_UP_TOK}){{0,2}})"
    rf"[ \t]+((?:{_ANY_FIRST}(?:[ \t-]+{_ANY_FIRST})?|[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ]\.))"
    r"([ \t]*\([A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ]"
    r"[A-Za-zÉÈÊËÀÂÄÎÏÔÖÙÛÜÇéèêëàâäîïôöùûüç\s.\-]{1,35}\))"
)
_PIPE_ROW_RX = re.compile(
    rf"(\|[ \t]*)({_UP_TOK}(?:[ \t]+{_UP_TOK}){{0,2}})"
    rf"([ \t]*\|[ \t]*)({_ANY_FIRST}(?:[ \t-]+{_ANY_FIRST})?)(?=[ \t]*(?:\||$|\r|\n))"
)
_JSON_PAIR_RX = re.compile(
    r'("nom"\s*:\s*")([^"]{2,40})("\s*,\s*"prenom"\s*:\s*")([^"]{2,40})(")',
    re.IGNORECASE,
)
_JSON_SINGLE_NOM_RX = re.compile(
    r'("nom"\s*:\s*")([A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ]'
    r"[A-Za-zÉÈÊËÀÂÄÎÏÔÖÙÛÜÇéèêëàâäîïôöùûüç\s\'-]{1,40})(\")",
    re.IGNORECASE,
)


def _format_given_name(raw_first: str) -> str:
    """Formate un prénom en casse titre ou préserve une initiale 'A.'."""
    clean: str = raw_first.strip()
    if len(clean) == 2 and clean.endswith("."):
        return clean.upper()
    parts: List[str] = [p for p in re.split(r"([ \t-]+)", clean) if p]
    out: List[str] = []
    for part in parts:
        if part.strip() == "" or part == "-":
            out.append(part)
        elif part.isupper():
            out.append(f"{part[:1].upper()}{part[1:].lower()}")
        else:
            out.append(part)
    return "".join(out)


def _sub_org_parens(m: re.Match, masker: Any) -> str:
    """Masque 'NOM Prénom/I. (Organisation)' en 'Prénom N. (Organisation)'."""
    at_pfx, last_u, first_raw, org_sfx = (
        m.group(1),
        m.group(2),
        m.group(3),
        m.group(4),
    )
    last_toks: List[str] = [t for t in last_u.split() if t]
    if not last_toks:
        return m.group(0)
    for tok in last_toks:
        if is_blocked_surname(masker, tok, allow_upper_collision=True):
            return m.group(0)
    first_fmt: str = _format_given_name(first_raw)
    l_init: str = format_surname_initials(last_u)
    repl: str = f"{at_pfx}{first_fmt} {l_init}{org_sfx}"
    masker._bump_stat("noms_masques")
    masker._record_vault(repl, m.group(0), "Identité / En-tête")
    return repl


def _sub_pipe_row(m: re.Match, masker: Any) -> str:
    """Masque '| NOM | Prénom' en '| N. | Prénom'."""
    p1, last_u, p2, first_raw = m.group(1), m.group(2), m.group(3), m.group(4)
    last_toks: List[str] = [t for t in last_u.split() if t]
    if not last_toks:
        return m.group(0)
    for tok in last_toks:
        if is_blocked_surname(masker, tok, allow_upper_collision=True):
            return m.group(0)
    l_init: str = format_surname_initials(last_u)
    repl: str = f"{p1}{l_init}{p2}{_format_given_name(first_raw)}"
    masker._bump_stat("noms_masques")
    masker._record_vault(repl, m.group(0), "Identité / Tableau")
    return repl


def _sub_json_pair(m: re.Match, masker: Any) -> str:
    """Masque une paire JSON 'nom' et 'prenom'."""
    masker._bump_stat("noms_masques")
    repl: str = (
        f"{m.group(1)}{format_surname_initials(m.group(2))}"
        f"{m.group(3)}{_format_given_name(m.group(4))}{m.group(5)}"
    )
    masker._record_vault(repl, m.group(0), "Identité / JSON")
    return repl


def _sub_json_single_nom(m: re.Match, masker: Any) -> str:
    """Masque un champ JSON isolé 'nom'."""
    masker._bump_stat("noms_masques")
    repl: str = f"{m.group(1)}{format_surname_initials(m.group(2))}{m.group(3)}"
    masker._record_vault(repl, m.group(0), "Identité / JSON")
    return repl


def mask_structured_identities(text: str, masker: Any) -> str:
    """Masque les identités structurées (en-têtes Outlook, tableaux, JSON)."""
    res: str = _ORG_PARENS_RX.sub(lambda m: _sub_org_parens(m, masker), text)
    if "|" in res:
        res = _PIPE_ROW_RX.sub(lambda m: _sub_pipe_row(m, masker), res)
    if '"nom"' in res.lower():
        res = _JSON_PAIR_RX.sub(lambda m: _sub_json_pair(m, masker), res)
        res = _JSON_SINGLE_NOM_RX.sub(lambda m: _sub_json_single_nom(m, masker), res)
    return res
