# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Expressions régulières autonomes de détection des données sensibles."""

import re

REGEX_EMAIL = re.compile(
    r"(?<!\d:)(?<![A-Za-z0-9._%+\-·])"
    r"[A-Za-z0-9][A-Za-z0-9_%+\-·]*"
    r"(?:[ \t]*[.\-·][ \t]*[A-Za-z0-9_%+\-]+)*"
    r"[ \t]*(?:@|\[at\]|\(at\))[ \t]*"
    r"[A-Za-z0-9.\-·]+(?:\[\.\]|\.|·)[A-Za-z]{2,}\b",
    re.IGNORECASE,
)
REGEX_PHONE = re.compile(
    r"(?<![\d.A-Za-zÀ-ÿ_])(?:"
    r"(?:\+33|0033)\s*(?:\(0\)\s*)?[1-9](?:[\s.\-/,]*\d){8}"
    r"|0\s*[1-9](?:[\s.\-/,]*\d){8}"
    r"|(?:\+|00)(?!33\b)[1-9]\d{0,2}(?:[\s.\-()/,]*\d){6,12}"
    r")(?!(?:\s*\d))"
)
REGEX_SHORT_INTERNAL_PHONE = re.compile(
    r"(?i:(?:t[ée]l(?:[ée]phone)?|n[°o]\s*court|ligne\s*directe|poste)"
    r"\s*[:\-]?\s*\d{2}[\s.\-]?\d{2}[\s.\-]?\d{2})(?!\d)"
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
    r"(?i:(?:num[ée]ro\s+fiscal|n[°o]\s*fiscal|identifiant\s+fiscal|spi)"
    r"\s*[:\-]?\s*\d{13})\b"
)
REGEX_FRANCE_TRAVAIL = re.compile(
    r"(?i:(?:identifiant|n[°o]|allocataire)\s*"
    r"(?:p[ôo]le\s*emploi|france\s*travail)\s*[:\-]?\s*\d{7}[A-Z])\b"
)
REGEX_CAF_ALLOCATAIRE = re.compile(
    r"(?i:(?:allocataire|n[°o]\s*caf|dossier\s*caf)\s*[:\-]?\s*\d{7,8})\b"
)
REGEX_OFFICIAL_MEDICAL_ID = re.compile(
    r"(?i:(?:cni|carte\s*nationale|passeport|permis\s*de\s*conduire|"
    r"titre(?:\s*de\s*s[ée]jour)?|rpps|adeli|finess)"
    r"\s*[:\-n°o\s]*[A-Z0-9]{8,15})\b"
)
REGEX_ISOLATED_12_DIGITS = re.compile(r"(?<![0-9A-Za-z/.\-])\d{12}(?![0-9A-Za-z/.\-])")
REGEX_BANK_TX_AND_CARDS = re.compile(
    r"(?i:(?:carte\s*(?:bancaire|cb|visa|mastercard)?|op[ée]ration|"
    r"transaction|mandat\s*sepa|rum)\s*[:\-n°o\s]*"
    r"(?:\*{4,}\d{4}|[A-Z0-9*]{6,24}))\b"
)
REGEX_MEETING_IDS = re.compile(
    r"(?i:(?:(?:id\s*(?:de\s*)?r[ée]union|meeting\s*id|visio|zoom|teams)"
    r"\s*[:\-]?\s*\d{3}[\s\-]?\d{3,4}[\s\-]?\d{3,4}#?|"
    r"\b\d{3}[\s\-]\d{3}[\s\-]\d{3}#|"
    r"(?:code\s*secret|passcode)\s*[:\-]?\s*[A-Za-z0-9]{4,12}))\b"
)
REGEX_LICENSE_PLATE = re.compile(
    r"\b(?:[A-Z]{2}[\s\-]?\d{3}[\s\-]?[A-Z]{2}|"
    r"\d{1,4}[\s\-]?[A-Z]{2,3}[\s\-]?\d{2})\b"
)
REGEX_ACCESS_CODES = re.compile(
    r"(?i:(?:code\s*(?:d['’]acc[èe]s|pin|digicode|porte|interphone|wifi)|"
    r"digicode|mot\s*de\s*passe|mdp|mp))(?:\s*[:\-]{1,2}\s*|\s+)"
    r"[A-Za-z0-9*#+\-@!$%&?._]{3,24}"
)
REGEX_ADMIN_REFS = re.compile(
    r"(?:"
    r"(?i:(?:r[ée]f[ée]rence|r[ée]f\.?|dossier|sinistre|contrat|police|"
    r"adh[ée]rent|immatriculation|siret|siren|commande|affaire\s*rg|"
    r"matricule)\s*[:\-n°o\s]*(?=[A-Z0-9\-/]{0,20}\d)[A-Z0-9\-/]{4,24})\b|"
    r"\b(?:AC|UR)\d{3,8}(?:-[A-Z0-9]{4,12})?\b|"
    r"\bId-[a-f0-9]{16,32}\b|"
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b|"
    r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"
    r")"
)
REGEX_URL = re.compile(r"https?://[^\s<>\"'\)\]]+|www\.[^\s<>\"'\)\]]+", re.IGNORECASE)
REGEX_GLUED_PERSON_BIRTH_DATE = re.compile(
    r"(?i:((?:datedenaiss|ddn|n[ée]e?\s*le|naissance)\s*[:\-]?\s*))"
    r"(?:(?:0?[1-9]|[12]\d|3[01])(?:0?[1-9]|1[0-2])(?:19|20)\d{2}|"
    r"(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0?[1-9]|[12]\d|3[01]))\b"
)
REGEX_BIRTH_DATE = re.compile(
    r"(?i:(n[ée]e?\s*le\s*|date\s*de\s*naissance\s*[:\-]?\s*|ddn\s*[:\-]?\s*|"
    r"born\s+on\s+|date\s+of\s+birth\s*[:\-]?\s*|nascid[oa]\s+em\s+|"
    r"data\s+de\s+nascimento\s*[:\-]?\s*))"
    r"(?:(?:0?[1-9]|[12]\d|3[01])[/.\-](?:0?[1-9]|1[0-2])[/.\-]|"
    r"(?:0?[1-9]|[12]\d|3[01])(?:er)?\s+"
    r"(?:janvier|f[ée]vrier|mars|avril|mai|juin|juillet|ao[ûu]t|"
    r"septembre|octobre|novembre|d[ée]cembre)\s+)((?:19|20)\d{2})"
)
REGEX_ID_DOC_DATES = re.compile(
    r"(?i:((?:d[ée]livr[ée]e?\s+le|valable\s+jusqu['’]au|"
    r"expir(?:e|ation)\s+le)\s*[:\-]?\s*))"
    r"(?:0?[1-9]|[12]\d|3[01])[/.\-](?:0?[1-9]|1[0-2])[/.\-](?:19|20)\d{2}\b"
)
_STREET_TYPE: str = (
    r"(?:[Rr]ue|RUE|[Rr]ua|[Aa]venue|AVENUE|[Aa]venida|[Aa][Vv]\.|AV|"
    r"[Bb]oulevard|BOULEVARD|[Bb][Dd]\.|BD|[Aa]ll[ée]e|ALL[ÉE]E|[Aa][Ll][Ll]\.|"
    r"[Ii]mpasse|IMPASSE|[Pp]lace|PLACE|[Pp]ra[çc]a|[Pp][Ll]\.|"
    r"[Cc]hemin|CHEMIN|[Cc][Hh][Ee]\.?|CHE|[Rr]oute|ROUTE|[Rr][Tt][Ee]\.|RTE|"
    r"[Ss]quare|[Qq]uai|[Pp]assage|[Cc]ours|COURS|[Cc][Rr][Ss]\.?|CRS|"
    r"[Vv]oie|[Ss]entier|[Ff]aubourg|[Tt]ravessa|[Aa]lameda|[Ss]treet|"
    r"[Ss][Tt]\.|[Rr]oad|[Rr][Dd]\.|[Ll]ane|[Ll][Nn]\.|[Dd]rive|[Dd][Rr]\.)"
)
_STREET_WORD: str = (
    r"(?:de|du|des|do|dos|das|d['’]|da|la|le|les|l['’]|"
    r"\d{1,3}\s*(?:[èe](?:me)?|er)?|"
    r"[A-Za-zÉÈÊËÀÂÄÎÏÔÖÙÛÜÇÃÕÁÍÓÚéèêëàâäîïôöùûüçãõáíóú'\-]{2,28})"
)
REGEX_STREET_ADDRESS = re.compile(
    rf"(?:\b\d{{1,4}}(?:\s*(?:bis|ter|quater|[A-Za-z]))?\s*,?\s*{_STREET_TYPE}"
    rf"(?:[ \t]+{_STREET_WORD}){{1,6}}|"
    r"(?<!\best\s)(?<!\bsont\s)(?<!\bétait\s)"
    rf"\b{_STREET_TYPE}(?:[ \t]+{_STREET_WORD}){{1,6}})"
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
