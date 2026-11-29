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

## 2. `ContextualIdentityDetector` (`text_anonymizer.ner_detector`)

* Détecte et masque automatiquement sans règles préalables :
  * Les civilités suivies d'un nom (`M. Dupont`, `Mme Claire Martin`, `Dr Lefebvre`).
  * Les paires `Prénom Nom` et `NOM Prénom` basées sur `known_first_names`, en
    ignorant les collisions lexicales (`surname_collisions`) et mots-outils.

## 3. `AnonymizerConfig` & `DeanonVaultManager`

* `AnonymizerConfig` : `numbered_placeholders`, `mask_ssn`, `mask_addresses`,
  `mask_urls`, `masked_birth_dates`, `extra_locations`, `known_first_names`.
* `DeanonVaultManager(vault_path="")` & `DocumentDeanonymizer` : index bidirectionnel
  `{jeton -> variantes}` et restitution atomique par sentinelles `\x00DEANON_SLOT_N\x00`.
