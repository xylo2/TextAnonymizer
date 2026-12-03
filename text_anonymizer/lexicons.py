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
        "a", "as", "ai", "ont", "avez", "avons", "avait", "avaient", "aura",
        "auront", "est", "es", "suis", "sont", "etes", "sommes", "etait",
        "etaient", "sera", "seront", "fait", "font", "faites", "faisons",
        "faisait", "fera", "va", "vas", "vont", "allez", "allons", "allait",
        "ira", "peut", "peuvent", "pouvez", "pouvons", "pouvait", "veut",
        "veulent", "voulez", "voulons", "voulait", "doit", "doivent", "devez",
        "devons", "devait", "sait", "savent", "savez", "savons", "savait",
        "dit", "disent", "dites", "disons", "disait", "prend", "prennent",
        "prenez", "prenait", "donne", "donnent", "donnez", "donnait", "met",
        "mettent", "mettez", "mettait", "passe", "passent", "passez",
        "passait", "reste", "restent", "restez", "restait", "tient",
        "vient", "viennent", "venez", "venait", "part", "partent", "partez",
        "partait", "lui", "leur", "le", "la", "les", "me", "te", "se",
        "nous", "vous", "en", "y", "ne", "pas", "plus", "bien", "mal",
        "trop", "tres", "aussi", "encore", "deja", "toujours", "jamais",
        "quand", "comment", "pourquoi", "combien", "ou", "avec", "sans",
        "pour", "dans", "sur", "sous", "chez", "vers", "et", "mais",
        "donc", "car", "que", "qui", "quoi", "dont", "si", "oui", "non",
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
        "mes", "tes", "ses", "notre", "votre", "leur", "nos", "vos", "leurs",
        "je", "tu", "il", "elle", "on", "nous", "vous", "ils", "elles",
        "qui", "que", "quoi", "dont", "ou", "quand", "comment", "pourquoi",
        "combien", "quel", "quelle", "quels", "quelles", "avec", "sans",
        "pour", "dans", "sur", "sous", "chez", "vers", "entre", "par",
        "et", "mais", "donc", "or", "ni", "car", "si", "oui", "non",
        "pas", "plus", "tres", "bien", "mal", "trop", "aussi", "encore",
        "deja", "toujours", "jamais", "tout", "tous", "toute", "toutes",
        "autre", "autres", "meme", "memes", "chaque", "aucun", "aucune",
        "est", "sont", "etait", "etaient", "sera", "seront", "etes", "sommes",
        "avez", "avons", "ont", "avait", "avaient", "aura", "auront",
        "fait", "font", "faites", "faisons", "faisait", "dit", "disent",
        "dites", "peut", "peuvent", "pouvez", "veut", "veulent", "voulez",
        "doit", "doivent", "devez", "sait", "savent", "savez", "va", "vont",
        "allez", "vient", "viennent", "venez", "prend", "prenez", "donne",
        "donnez", "passe", "passez", "reste", "restez", "merci", "bonjour",
        "bonsoir", "salut", "cordialement", "objet", "sujet", "date",
        "heure", "lieu", "page", "pages", "total", "dossier", "document",
        "fichier", "piece", "jointe", "annexe", "copie", "original",
        "version", "note", "avis", "compte", "rendu", "bilan", "rapport",
        "synthese", "contrat", "facture", "devis", "attestation",
        "certificat", "ordonnance", "courrier", "lettre", "message",
        "mail", "email", "telephone", "adresse", "ville", "pays",
        "france", "europe", "mairie", "prefecture", "tribunal", "docteur",
        "professeur", "madame", "monsieur", "maitre", "cabinet", "clinique",
        "hopital", "centre", "laboratoire", "pharmacie", "banque",
        "assurance", "mutuelle", "caisse", "impots", "article", "famille",
        "parent", "parents", "pere", "mere", "papa", "maman", "fils",
        "fille", "filles", "frere", "freres", "soeur", "soeurs", "enfant",
        "enfants", "bebe", "ecole", "college", "lycee", "classe",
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
