# TextAnonymizer (`text_anonymizer`)

[![Tests Ubuntu & Windows](https://github.com/xylo2/TextAnonymizer/actions/workflows/ci.yml/badge.svg)](https://github.com/xylo2/TextAnonymizer/actions/workflows/ci.yml)

Librairie Python **100 % locale, hors-ligne et sans dépendance externe** (stdlib pure)
dédiée au masquage contextuel des données personnelles (identités, téléphones,
e-mails, NIR, adresses, dates sensibles, URLs) et à leur réversibilité sécurisée via
un coffre local (`DeanonVaultManager`).

Distribué sous licence libre **GNU GPL v3**.

---

## Installation

    pip install git+https://github.com/xylo2/TextAnonymizer.git

---

## Exemple d'utilisation rapide

    from text_anonymizer import AnonymizerConfig, TextAnonymizer

    cfg = AnonymizerConfig(
        numbered_placeholders=True,
        masked_birth_dates=["14/07/1985"],
        extra_locations=["Ville-Alpha"],
    )
    engine = TextAnonymizer(
        config=cfg,
        rules={"Camille Dupont": "Camille D."},
        vault_path="audits/deanon_vault.json",
    )

    masked = engine.anonymize("Camille Dupont (14/07/1985) habite Ville-Alpha.")
    engine.save_vault()

    # Restitution nominative après traitement IA
    restored = engine.deanonymize(masked)

---

## Architecture & Documentation d'interface

Consultez **[docs/TEXT_ANONYMIZER_INTERFACE.md](docs/TEXT_ANONYMIZER_INTERFACE.md)**
pour la spécification complète des signatures, paramètres et contrats de sortie.

* `text_anonymizer/engine.py` : façade haut niveau `TextAnonymizer`.
* `text_anonymizer/config.py` : configuration `AnonymizerConfig` et dates personnalisées.
* `text_anonymizer/masker.py` : moteur multi-passes `SensitiveTextMasker`.
* `text_anonymizer/rules_loader.py` : chargement des règles `ContactRulesLoader`.
* `text_anonymizer/deanon_vault.py` : coffre de réversibilité `DeanonVaultManager`.
* `text_anonymizer/deanonymizer.py` : restitution par sentinelles `DocumentDeanonymizer`.

---

## Tests unitaires & couverture (>= 85 %)

    python tools/run_tests_clip.py
    coverage report --fail-under=85
