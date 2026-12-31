# Suivi des tâches — TextAnonymizer

> **Consigne IA obligatoire :**
> 1. **Ordre de criticité** : traiter les tâches par ordre
>    décroissant de criticité (bugs de masquage et cohérence des
>    données d'abord, puis unification/factorisation et plafonds
>    de taille, puis qualité des tests).
> 2. **Granularité** : traiter les tâches **lot par lot** tels que
>    regroupés ci-dessous.
> 3. **Validation & Nettoyage** : une tâche n'est considérée comme
>    terminée qu'après **validation complète par les tests
>    unitaires** (`test TextAnonymizer` avec 0 erreur test et
>    0 erreur qualité) **et validation du commit Git**. Supprimer
>    toute tâche terminée de ce fichier `TODO.md`.

## Reste à faire (Prochaines étapes par ordre de criticité)

### Lot 3 — Découpage des fichiers et fonctions > seuils d'avertissement
* **Commande d'export :**
  `export TextAnonymizer -m code -s TODO.md text_anonymizer/chunk_pipeline.py text_anonymizer/masker.py text_anonymizer/rules_loader.py`
- [ ] Extraire `_mask_addresses_and_locations` (43 lignes) et `_mask_emails_and_phones` de `chunk_pipeline.py` (228 lignes) vers un module dédié `text_anonymizer/contact_passes.py` pour passer sous les 150 lignes et 35 lignes/fonction.
- [ ] Alléger `masker.py` (235 lignes) en isolant la compilation des automates regex dans un helper dédié, et scinder `rules_loader.py::load_all` (37 lignes) et `register_inline_rule` (37 lignes).

### Lot 4 — Qualité des tests : Suppression du couplage interne & Découpage
* **Commande d'export :**
  `export TextAnonymizer -m tests -s TODO.md`
- [ ] Remplacer l'appel privé `masker._replace_fast_target(mock.Mock(...))` dans `tests/test_edge_cases_coverage.py` par un test passant exclusivement par l'API publique `TextAnonymizer.anonymize()`.
- [ ] Scinder `tests/test_text_anonymizer_lib.py::test_rules_files_manual_only_and_primitives` (67 lignes) en méthodes unitaires distinctes (< 45 lignes chacune) et retirer `test_module_definitions_coverage.py` une fois les comportements couverts directement.
