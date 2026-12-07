# Contrats d'interface `TextAnonymizer`

Document de référence pour garantir le respect exact des signatures, paramètres,
formats de données et fichiers échangés.

## 1. Point d'entrée public (`text_anonymizer`)
Classes exposées par `from text_anonymizer import ...` :
- `TextAnonymizer` : façade haut niveau combinant configuration, règles, masquage et coffre.
- `AnonymizerConfig` : dataclass de configuration et chargement des lexiques embarqués.
- `ContactRulesLoader` : chargeur et indexeur de règles `Cible = Alias`.
- `ContextualIdentityDetector` : détecteur contextuel sans règles (civilités et paires Prénom/Nom).
- `SensitiveTextMasker` : moteur de masquage contextuel multi-passes.
- `DeanonVaultManager` : gestionnaire du coffre local de réversibilité JSON.
- `DocumentDeanonymizer` : moteur de restitution nominative sans collisions en cascade.
- `PdfVisualRedactor` : caviardage visuel irréversible des pièces PDF via PyMuPDF.
- `TechnicalLogSanitizer` : masquage des identités et coordonnées dans les journaux techniques.
- `AiFollowupPromptBuilder` : extraction des demandes IA et génération de requêtes de suivi.

## 2. Configuration (`text_anonymizer.config.AnonymizerConfig`)
Dataclass initialisant par défaut les dictionnaires embarqués dans `text_anonymizer/data/` :
- `first_names_file: str` : chemin vers `prenoms.txt` (défaut : dictionnaire embarqué).
- `locations_file: str` : chemin vers `villes_masquees.txt` (défaut : dictionnaire embarqué).
- `surname_collisions_file: str` : chemin vers `collisions_noms.txt` (défaut : dictionnaire embarqué).
- `excluded_words_file: str` : chemin vers `mots_exclus.txt` (défaut : dictionnaire embarqué).
- `contacts_file`, `manual_contacts_file`, `discovered_contacts_file`, `discovered_chats_file: str = ""` :
  chemins optionnels vers des fichiers de règles `Cible = Alias`.
- `numbered_placeholders: bool = False` : génère des jetons numérotés (`[LIEU_01]`, `[DATE_01]`,
  `[ADRESSE_01]`, `[NUM_SECU_01]`, `[URL_01]`) au lieu de balises génériques (`[LIEU_MASQUE]`, etc.).
- `mask_ssn: bool = True` : masque les numéros de Sécurité sociale (NIR 13 ou 15 chiffres).
- `mask_addresses: bool = True` : masque les adresses postales, codes postaux et établissements.
- `mask_urls: bool = True` : masque les adresses web (`http://`, `https://`, `www.`).
- `mask_financial_and_admin_ids: bool = True` : masque IBAN, BIC, références fiscales/administratives.
- `masked_birth_dates: List[str]` : dates sensibles supplémentaires à masquer (formats `JJ/MM/AAAA`
  ou `AAAA-MM-JJ`, compilées en motif tolérant les séparateurs).
- `extra_locations: List[str]` : communes ou lieux supplémentaires à masquer.
- `known_first_names`, `masked_locations`, `surname_collisions`, `excluded_words: Set[str]` :
  ensembles normalisés (minuscules sans accents) alimentés automatiquement au démarrage.

## 3. Façade principale (`text_anonymizer.engine.TextAnonymizer`)
- `TextAnonymizer(config: Optional[AnonymizerConfig] = None, rules: Optional[Dict[str, str]] = None, vault_path: str = "", numbered_placeholders: bool = False)` :
  - Initialise la configuration, charge les règles fichiers et inline (`rules`), ouvre le coffre
    JSON (`vault_path`) s'il existe et compile les automates regex.
- `add_rule(target: str, alias: str) -> None` : ajoute dynamiquement une règle `Cible -> Alias`
  en mémoire et recompile les motifs.
- `anonymize(text: str, stats: Optional[Dict[str, int]] = None) -> str` :
  - Masque `text` et retourne la version protégée.
  - Si `stats` est fourni, incrémente les clés `"noms_masques"`, `"coordonnees_masquees"`,
    `"lieux_dates_masques"` et `"identifiants_masques"`.
- `deanonymize(anonymized_text: str) -> str` : restitue les valeurs d'origine enregistrées dans
  `self.vault` via des sentinelles nulles sans risque de remplacement en cascade.
- `save_vault() -> None` : sauvegarde atomiquement le coffre sur disque si `vault_path` est défini.

## 4. Coffre de réversibilité & Restitution (`DeanonVaultManager` & `DocumentDeanonymizer`)
- `DeanonVaultManager(vault_path: str = "")` :
  - `load() -> None` : recharge les correspondances depuis le JSON `{"total_tokens": N, "entries": {...}}`.
  - `get_or_create_numbered_token(prefix: str, original_value: str, category: str) -> str` :
    retourne un jeton déterministe `[PREFIX_01]` ou `[PREFIX_MASQUE]` si `original_value` est vide.
  - `record_mapping(token: str, original_value: str, category: str) -> None` : enregistre une occurrence.
  - `get_all_ranked_entries() -> Dict[str, List[Tuple[str, str]]]` : retourne `{jeton: [(valeur, catégorie)]}`
    trié par fréquence décroissante.
  - `save() -> None` : persiste le JSON de manière atomique (`tempfile` + `os.replace`).
- `DocumentDeanonymizer.apply_replacements_to_text(text: str, proposals: List[Dict[str, Any]]) -> str` :
  applique une liste de propositions `{"token": str, "proposed": str, "apply": bool}` en triant par
  longueur décroissante et en isolant chaque substitution par sentinelle `\x00DEANON_SLOT_N\x00`.

## 5. Caviardage PDF, journaux et suivi IA
- `PdfVisualRedactor(config: Optional[AnonymizerConfig] = None, output_dir: str = "", extra_terms: Optional[Iterable[str]] = None)` :
  `redact_pdf_file(pdf_path, dest_path, base_terms=None) -> int` et `redact_directory(sources_dir, extra_files=None, ignored_dirs=None) -> Tuple[int, int, str]`.
- `TechnicalLogSanitizer(rule_files: Optional[Iterable[str]] = None, inline_rules: Optional[Dict[str, str]] = None)` :
  `sanitize_line(line: str) -> str`.
- `AiFollowupPromptBuilder.extract_ai_requests(raw_ai_text, max_items=8) -> List[str]`,
  `build_followup_prompt(raw_ai_text, new_batch_files=None, extra_notes="") -> str`,
  `list_recent_batch_files(results_dir, limit=10) -> List[str]`.

## 6. Primitives utilitaires (`text_anonymizer.text_ops`)
- `normalize_word(word: str) -> str`, `normalize_identifier(identifier: str) -> str`,
  `normalize_fr_phone(raw_val: str) -> str`, `normalize_any_phone(raw_phone: str) -> str`,
  `atomic_write_text(target_path: str, content: str, encoding: str = "utf-8") -> None`.
