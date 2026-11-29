# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Utilisateur_A
"""Listes lexicales de mots courants et stopwords pour masquage et audit."""

from typing import FrozenSet


class MaskerLexicons:
    """Dictionnaires de protection contre les faux positifs de masquage."""

    SAFE_UPPER_WORDS: FrozenSet[str] = frozenset({
        "LE", "LA", "LES", "UN", "UNE", "DES", "DU", "AU", "AUX", "DE",
        "DANS", "SUR", "SOUS", "PAR", "POUR", "AVEC", "SANS", "CHEZ",
        "VERS", "ENTRE", "EST", "SONT", "ET", "OU", "MAIS", "DONC", "OR",
        "NI", "CAR", "QUE", "QUI", "QUOI", "DONT", "CE", "CET", "CETTE",
        "CES", "MON", "TON", "SON", "NOTRE", "VOTRE", "LEUR", "JE", "TU",
        "IL", "ELLE", "NOUS", "VOUS", "ILS", "ELLES", "ON", "NE", "PAS",
        "PLUS", "TRES", "BIEN", "MAL", "TOUT", "TOUS", "TOUTE", "TOUTES",
        "AUCUN", "CHAQUE", "AUTRE", "MEME", "TEL", "QUEL", "QUELLE",
        "VOIR", "FAIRE", "DIRE", "ALLER", "AVOIR", "ETRE", "POUVOIR",
        "VOULOIR", "DEVOIR", "SAVOIR", "FALLOIR", "VALOIR", "PRENDRE",
        "DATE", "OBJET", "SUJET", "PIECE", "JOINTE", "PJ", "URGENT",
        "IMPORTANT", "NOTE", "NOTES", "AVIS", "RAPPORT", "BILAN", "COMPTE",
        "RENDU", "SYNTHESE", "RESUME", "CONCLUSION", "SUITE", "FIN",
        "DEBUT", "TOTAL", "HORS", "TAXE", "TTC", "TVA", "HT", "EURO",
        "EUROS", "LUNDI", "MARDI", "MERCREDI", "JEUDI", "VENDREDI",
        "SAMEDI", "DIMANCHE", "JANVIER", "FEVRIER", "MARS", "AVRIL", "MAI",
        "JUIN", "JUILLET", "AOUT", "SEPTEMBRE", "OCTOBRE", "NOVEMBRE",
        "DECEMBRE", "NORD", "SUD", "EST", "OUEST", "CENTRE", "FRANCE",
        "PARIS", "LYON", "MARSEILLE", "BORDEAUX", "LILLE", "NANTES",
        "TOULOUSE", "STRASBOURG", "RENNES", "CAEN", "ROUEN", "HAVRE",
        "TEL", "FAX", "GSM", "PORT", "MAIL", "EMAIL", "WEB", "SITE",
        "HTTP", "HTTPS", "WWW", "COM", "ORG", "NET", "FR", "EU", "PDF",
        "DOC", "DOCX", "XLS", "XLSX", "PPT", "PPTX", "TXT", "JPG", "JPEG",
        "PNG", "GIF", "MP3", "MP4", "WAV", "AVI", "ZIP", "RAR", "7Z",
        "TAR", "GZ", "ISO", "EXE", "DLL", "OK", "OUI", "NON", "SI",
        "BONJOUR", "BONSOIR", "SALUT", "MERCI", "CORDIALEMENT",
        "SINCEREMENT", "AMICALEMENT", "BISOUS", "RAS", "NC", "ND", "NR",
        "NA", "NB", "PS", "PPS", "REF", "NO", "NUM", "CODE", "ID", "IBAN",
        "BIC", "RIB", "NIR", "SS", "SECU", "CAF", "CPAM", "MSA", "ARS",
        "MDPH",
    })
    EXTRA_SAFE_UPPER: FrozenSet[str] = frozenset({
        "CHU", "CHR", "CMP", "CATTP", "HDJ", "IME", "IMPRO", "SESSAD",
        "CAMSP", "PMI", "ASE", "PJJ", "JAF", "TGI", "TJ", "AVOCAT",
        "JUGE", "GREFFIER", "HUISSIER", "NOTAIRE", "EXPERT", "MEDECIN",
        "DOCTEUR", "DR", "PR", "PROFESSEUR", "INFIRMIER", "INFIRMIERE",
        "IDE", "KINE", "ORTHO", "PSY", "PSYCHOLOGUE", "PSYCHIATRE",
        "PEDIATRE", "GENERALISTE", "SPECIALISTE", "MME", "MADAME",
        "MR", "MONSIEUR", "MLLE", "MADEMOISELLE", "FAMILLE", "PARENT",
        "PARENTS", "PERE", "MERE", "PAPA", "MAMAN", "FILS", "FILLE",
        "FRERE", "SOEUR", "ONCLE", "TANTE", "COUSIN", "COUSINE",
        "GRAND", "PETIT", "ENFANT", "ENFANTS", "BEBE", "ECOLE",
        "COLLEGE", "LYCEE", "CLASSE", "CP", "CE1", "CE2", "CM1", "CM2",
    })

    VERBS_AND_PRONOUNS_FOLLOWING_FIRSTNAME: FrozenSet[str] = frozenset({
        "a", "as", "ai", "ont", "avait", "avaient", "aura", "auront",
        "est", "es", "suis", "sont", "etait", "etaient", "sera", "seront",
        "fait", "font", "faisait", "fera", "va", "vas", "vont", "allait",
        "ira", "peut", "peuvent", "pouvait", "veut", "veulent", "voulait",
        "doit", "doivent", "devait", "sait", "savent", "savait", "dit",
        "disent", "disait", "prend", "prennent", "prenait", "donne",
        "donnent", "donnait", "met", "mettent", "mettait", "passe",
        "passent", "passait", "reste", "restent", "restait", "tient",
        "vient", "viennent", "venait", "part", "partent", "partait",
        "lui", "leur", "le", "la", "les", "me", "te", "se", "nous",
        "vous", "en", "y", "ne", "pas", "plus", "bien", "mal", "trop",
        "tres", "aussi", "encore", "deja", "toujours", "jamais", "avec",
        "sans", "pour", "dans", "sur", "sous", "chez", "vers", "et", "ou",
        "mais", "donc", "car", "que", "qui", "quoi", "dont",
    })

    CASE_SENSITIVE_LOCATIONS: FrozenSet[str] = frozenset({
        "rots", "ifs", "boulon", "clin", "orge", "aire", "sens", "nice",
        "pau", "auch", "fiers", "fier", "fiere", "fieres", "vers", "car",
        "bon", "fort", "clair", "claire", "grand", "petit", "haut", "bas",
        "saint", "sainte", "mont", "val", "pont", "port", "bois", "champ",
    })


class AuditLexicons:
    """Listes lexicales de mots-outils pour l'audit des noms résiduels."""

    COMPOUND_PLACE_PARTICLES: FrozenSet[str] = frozenset({
        "de", "du", "des", "d", "sur", "sous", "en", "les", "la", "le",
        "aux", "au",
    })
    COMMON_FRENCH_STOPWORDS: FrozenSet[str] = frozenset({
        "le", "la", "les", "un", "une", "des", "du", "de", "au", "aux",
        "ce", "cet", "cette", "ces", "mon", "ton", "son", "ma", "ta", "sa",
        "je", "tu", "il", "elle", "on", "nous", "vous", "ils", "elles",
        "qui", "que", "quoi", "dont", "ou", "et", "mais", "donc", "or",
        "bonjour", "bonsoir", "salut", "merci", "cordialement", "objet",
        "sujet", "date", "heure", "lieu", "page", "pages", "total",
        "dossier", "document", "fichier", "piece", "jointe", "annexe",
        "copie", "original", "version", "note", "avis", "compte", "rendu",
        "bilan", "rapport", "synthese", "contrat", "facture", "devis",
        "attestation", "certificat", "ordonnance", "courrier", "lettre",
        "message", "mail", "email", "telephone", "adresse", "ville",
        "pays", "france", "europe", "mairie", "prefecture", "tribunal",
        "docteur", "professeur", "madame", "monsieur", "maitre", "cabinet",
        "clinique", "hopital", "centre", "laboratoire", "pharmacie",
        "banque", "assurance", "mutuelle", "caisse", "impots", "article",
        "lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi",
        "dimanche", "janvier", "fevrier", "mars", "avril", "mai", "juin",
        "juillet", "aout", "septembre", "octobre", "novembre", "decembre",
    })
    AMBIGUOUS_FIRST_NAMES: FrozenSet[str] = frozenset({
        "aime", "aimee", "ange", "aube", "aurore", "blanc", "blanche",
        "bon", "cerise", "clair", "claire", "clement", "constance",
        "desire", "douce", "esperance", "fidele", "fleur", "flore",
        "france", "gai", "grace", "guy", "honore", "iris", "jean", "joie",
        "joli", "joy", "juste", "laurier", "loup", "luce", "lumiere",
        "marc", "marine", "max", "may", "modeste", "noel", "olive", "paix",
        "parfait", "patience", "pierre", "premier", "prime", "prudence",
        "rose", "sage", "sauveur", "solange", "soleil", "victoire",
        "violette",
    })
