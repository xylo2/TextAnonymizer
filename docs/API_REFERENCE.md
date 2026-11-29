# Référence API — TextAnonymizer (`text_anonymizer`)

## 1. `TextAnonymizer` (`text_anonymizer.engine`)

Façade principale prête à l'emploi combinant configuration, règles de substitution,
moteur multi-passes et coffre de réversibilité.

* `TextAnonymizer(config=None, rules=None, vault_path="", numbered_placeholders=False)`
  * `config` : instance optionnelle d'`AnonymizerConfig`.
  * `rules` : dictionnaire `{cible: alias}` chargé immédiatement en mémoire.
  * `vault_path` : chemin vers un fichier JSON de coffre (chargé s'il existe).
  * `numbered_placeholders` : active les jetons numérotés `[DATE_01]`, `[LIEU_01]`.
* `add_rule(target: str, alias: str) -> None` : ajoute une règle et recompile.
* `anonymize(text: str, stats: Optional[Dict[str, int]] = None) -> str` : masque le texte
  et alimente le dictionnaire `stats` (`noms_masques`, `coordonnees_masquees`,
  `lieux_dates_masques`, `identifiants_masques`).
* `deanonymize(anonymized_text: str) -> str` : restitue les valeurs d'origine sans
  collision en cascade grâce aux sentinelles nulles.
* `save_vault() -> None` : persiste le coffre JSON de façon atomique sur disque.

## 2. `AnonymizerConfig` (`text_anonymizer.config`)

* `numbered_placeholders: bool` (défaut `False`) : jetons numérotés vs statiques.
* `mask_ssn: bool`, `mask_addresses: bool`, `mask_urls: bool` : activation par catégorie.
* `masked_birth_dates: List[str]` : dates cibles (`JJ/MM/AAAA` ou `AAAA-MM-JJ`).
* `extra_locations: List[str]` : communes supplémentaires à masquer.

## 3. `DeanonVaultManager` & `DocumentDeanonymizer`

* `DeanonVaultManager(vault_path="")` : index bidirectionnel `{jeton -> variantes}`
  trié par fréquence décroissante (`get_all_ranked_entries()`).
* `DocumentDeanonymizer.apply_replacements_to_text(text, proposals)` : substitution
  atomique par sentinelles `\x00DEANON_SLOT_N\x00` triée par longueur décroissante.
