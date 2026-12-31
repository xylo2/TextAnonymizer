# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Exécution optimisée du pipeline de masquage par tranches de texte."""

import re
from typing import Any, List, Set
from text_anonymizer.entity_passes import (
    mask_dates_and_ids,
    mask_mrz_tokens,
    restore_css_attributes,
    stash_css_attributes,
    unglue_ocr_tokens,
)
from text_anonymizer.lexicons import AuditLexicons
from text_anonymizer.structured_identity_pass import mask_structured_identities
from text_anonymizer.text_ops import (
    normalize_any_phone,
    normalize_identifier,
    normalize_word,
)
from text_anonymizer.text_utils import DocumentTextUtils

_HAS_DIGIT_RX = re.compile(r"\d")
_FACILITY_HINT_RX = re.compile(
    r"\b(?:CHU|CHR|EHPAD|IME|SESSAD|CAMSP|CMP|CATTP|PMI|CAF|CPAM|MDPH|"
    r"Gare|Clinique|H[ôo]pital)\b"
)
_EMAIL_USER_RX = re.compile(
    r"(?<![A-Za-z0-9._%+\-])([a-z][a-z\-]{1,20})\s*\.\s*([a-z][a-z\-]{2,25})"
    r"(?:\s*-\s*externe)?(?=\s*(?:@|\[at\]|\(at\)|\b))",
    re.IGNORECASE,
)
_BARE_EMAIL_USER_RX = re.compile(
    r"(?<![A-Za-z0-9._%+\-@])([a-z][a-z\-]{1,20})\.([a-z][a-z\-]{2,25})"
    r"(?:-externe)?(?![A-Za-z0-9._%+\-@])"
)
_HEADER_LINE_RX = re.compile(
    r"(?im)^(?:De|From|Exp[ée]diteur|[ÀA]|To|Cc|Cci|Bcc|Envoy[ée]\s+par)\s*:\s*(.+)$"
)
_ALIAS_FOLLOW_RX = re.compile(r"^\s+[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ]\.")
_ALIAS_PRECEDE_RX = re.compile(r"(?:^|\s)[A-ZÉÈÊËÀÂÄÎÏÔÖÙÛÜÇ]\.\s+$")


def _clean_obfuscated_email(raw_email: str) -> str:
    """Nettoie espaces, [at] et points médians d'une adresse e-mail."""
    cleaned: str = re.sub(r"\s+", "", raw_email.strip())
    cleaned = re.sub(r"\[at\]|\(at\)", "@", cleaned, flags=re.IGNORECASE)
    cleaned = cleaned.replace("[.]", ".").replace("·", ".")
    return normalize_identifier(cleaned)


def _mask_locations_only(text: str, masker: Any) -> str:
    """Masque les communes configurées en respectant la casse sensible."""
    if not masker.locations_regex:
        return text

    def _sub_loc(m: re.Match) -> str:
        """Remplace une commune détectée."""
        raw: str = m.group(0)
        if (
            normalize_word(raw) in masker.CASE_SENSITIVE_LOCATIONS
            and not raw[:1].isupper()
        ):
            return raw
        masker._bump_stat("lieux_dates_masques")
        return masker._mask_entity_value(raw, "[LIEU_MASQUE]", "LIEU", "Lieu")

    return masker.locations_regex.sub(_sub_loc, text)


def _mask_addresses_and_locations(text: str, masker: Any, has_digits: bool) -> str:
    """Masque les numéros de Sécurité sociale, adresses et communes."""
    res: str = text
    if has_digits and masker.config.mask_ssn:
        for rx in (
            DocumentTextUtils.REGEX_SSN,
            DocumentTextUtils.REGEX_SSN_OCR_GLUED,
        ):
            res = masker._sub_regex_tracked(
                rx,
                res,
                "[NUM_SECU_MASQUE]",
                "NUM_SECU",
                "Identifiant",
                "identifiants_masques",
            )
    if masker.config.mask_addresses:
        if has_digits:
            res = masker._sub_regex_tracked(
                DocumentTextUtils.REGEX_POSTAL_CITY,
                res,
                "[ADRESSE_MASQUEE]",
                "ADRESSE",
                "Adresse",
                "lieux_dates_masques",
            )
        res = masker._sub_regex_tracked(
            DocumentTextUtils.REGEX_STREET_ADDRESS,
            res,
            "[ADRESSE_MASQUEE]",
            "ADRESSE",
            "Adresse",
            "lieux_dates_masques",
        )
        if _FACILITY_HINT_RX.search(res):
            res = masker._sub_regex_tracked(
                DocumentTextUtils.REGEX_FACILITIES_AND_ZONES,
                res,
                "[ETABLISSEMENT_LIEU_MASQUE]",
                "ETABLISSEMENT",
                "Établissement",
                "lieux_dates_masques",
            )
    return _mask_locations_only(res, masker)


def _sub_single_email(m: re.Match, masker: Any) -> str:
    """Remplace une correspondance d'adresse e-mail."""
    masker._bump_stat("coordonnees_masquees")
    nm: str = _clean_obfuscated_email(m.group(0))
    av: str = masker.rules.email_to_alias.get(nm) or masker.get_or_create_token(
        nm or m.group(0), "EMAIL"
    )
    masker._record_vault(av, m.group(0).strip(), "E-mail")
    return av


def _sub_single_phone(m: re.Match, masker: Any) -> str:
    """Remplace une correspondance de numéro de téléphone."""
    masker._bump_stat("coordonnees_masquees")
    nt: str = normalize_any_phone(m.group(0))
    phones = masker.rules.target_phones
    av: str = (
        phones.get(nt)
        if (nt and nt in phones)
        else masker.get_or_create_token(m.group(0), "TEL")
    )
    masker._record_vault(av, m.group(0).strip(), "Téléphone")
    return av


def _sub_short_phone(m: re.Match, masker: Any) -> str:
    """Remplace un numéro court interne."""
    masker._bump_stat("coordonnees_masquees")
    tok: str = masker.get_or_create_token(m.group(0), "TEL")
    masker._record_vault(tok, m.group(0).strip(), "Téléphone interne")
    return tok


def _sub_bare_email_user(m: re.Match, masker: Any) -> str:
    """Masque un identifiant isolé 'prenom.nom' en 'Prénom N.'."""
    if not masker._is_known_first_name(m.group(1)):
        return m.group(0)
    masker._bump_stat("noms_masques")
    repl: str = f"{m.group(1).capitalize()} {m.group(2)[:1].upper()}."
    masker._record_vault(repl, m.group(0), "Identifiant e-mail")
    return repl


def _mask_emails_and_phones(text: str, masker: Any, has_digits: bool) -> str:
    """Masque les adresses e-mail, identifiants prenom.nom et téléphones."""
    res: str = text
    low: str = res.lower()
    if "@" in res or "[at]" in low or "(at)" in low:
        res = DocumentTextUtils.REGEX_EMAIL.sub(
            lambda m: _sub_single_email(m, masker), res
        )
    if "." in res:
        res = _BARE_EMAIL_USER_RX.sub(lambda m: _sub_bare_email_user(m, masker), res)
    if has_digits:
        res = DocumentTextUtils.REGEX_PHONE.sub(
            lambda m: _sub_single_phone(m, masker), res
        )
        res = DocumentTextUtils.REGEX_SHORT_INTERNAL_PHONE.sub(
            lambda m: _sub_short_phone(m, masker), res
        )
    return res


def _collect_chunk_first_names(text: str, masker: Any) -> Set[str]:
    """Repère les prénoms des participants cités dans les en-têtes ou e-mails."""
    found: Set[str] = set()
    word_rx = re.compile(r"[A-Za-zÉÈÊËÀÂÄÎÏÔÖÙÛÜÇéèêëàâäîïôöùûüç\-]{3,}")
    amb = AuditLexicons.AMBIGUOUS_FIRST_NAMES
    for m_hdr in _HEADER_LINE_RX.finditer(text):
        for tok in word_rx.findall(m_hdr.group(1)):
            nw: str = normalize_word(tok)
            if masker._is_known_first_name(tok) and nw not in amb:
                found.add(nw)
    for m_em in _EMAIL_USER_RX.finditer(text):
        f_tok: str = m_em.group(1)
        nw = normalize_word(f_tok)
        if masker._is_known_first_name(f_tok) and nw not in amb:
            found.add(nw)
    return found


def _mask_isolated_thread_first_names(
    text: str, masker: Any, thread_firsts: Set[str]
) -> str:
    """Masque les prénoms isolés du fil sans altérer les alias 'Prénom I.'."""
    if not thread_firsts:
        return text
    pats: List[str] = []
    for fn in sorted(thread_firsts, key=lambda s: (-len(s), s)):
        pats.append("".join(DocumentTextUtils.char_to_ocr_regex(ch) for ch in fn))
    rx = re.compile(rf"\b(?:{'|'.join(pats)})\b", re.IGNORECASE)

    def _sub_fn(m: re.Match) -> str:
        """Remplace un prénom isolé du fil par son initiale majuscule."""
        raw: str = m.group(0)
        if (
            not raw[:1].isupper()
            or _ALIAS_FOLLOW_RX.match(text[m.end() :])
            or _ALIAS_PRECEDE_RX.search(text[: m.start()])
        ):
            return raw
        masker._bump_stat("noms_masques")
        init_tok: str = f"{raw[:1].upper()}."
        masker._record_vault(init_tok, raw, "Prénom isolé")
        return init_tok

    return rx.sub(_sub_fn, text)


def _mask_contacts_and_urls(text: str, masker: Any, has_digits: bool) -> str:
    """Masque les URLs puis délègue le masquage des e-mails et téléphones."""
    res: str = text
    low: str = res.lower()
    if masker.config.mask_urls and ("http" in low or "www." in low):
        res = masker._sub_regex_tracked(
            DocumentTextUtils.REGEX_URL,
            res,
            "[URL_MASQUEE]",
            "URL",
            "URL",
            "coordonnees_masquees",
        )
    return _mask_emails_and_phones(res, masker, has_digits)


def _sub_upper_surname(m: re.Match, masker: Any) -> str:
    """Remplace un nom de famille en majuscules déduit des règles."""
    masker._bump_stat("noms_masques")
    alias: str = masker.rules.auto_surnames.get(
        normalize_word(m.group(0)), f"{m.group(0)[:1].upper()}."
    )
    masker._record_vault(alias, m.group(0), "Nom de famille")
    return alias


def process_text_chunk(chunk: str, masker: Any) -> str:
    """Exécute la chaîne complète de masquage sur une tranche de 16 Ko."""
    res: str = DocumentTextUtils.repair_mojibake(chunk)
    res = mask_mrz_tokens(res, masker)
    css_stash: List[str] = []
    res = stash_css_attributes(res, css_stash)
    res = unglue_ocr_tokens(res, masker._split_glued_first_upper)
    thread_firsts: Set[str] = _collect_chunk_first_names(res, masker)
    has_digits: bool = bool(_HAS_DIGIT_RX.search(res))
    res = mask_dates_and_ids(res, masker, has_digits)
    if masker.fast_replacer_regex:
        res = masker.fast_replacer_regex.sub(masker._replace_fast_target, res)
    if masker.upper_surnames_regex:
        res = masker.upper_surnames_regex.sub(
            lambda m: _sub_upper_surname(m, masker), res
        )
    res = mask_structured_identities(res, masker)
    for k_tag in ("tfl", "fdu", "lf", "fl", "tl", "ini"):
        rx_obj = masker.identity_regexes.get(k_tag)
        if rx_obj:
            res = rx_obj.sub(
                lambda m, kt=k_tag: masker._replace_identity_match(m, kt), res
            )
    res = _mask_addresses_and_locations(res, masker, has_digits)
    res = _mask_contacts_and_urls(res, masker, has_digits)
    res = _mask_isolated_thread_first_names(res, masker, thread_firsts)
    return restore_css_attributes(res, css_stash)
