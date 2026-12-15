# Pistes d'amélioration — Pipeline DevSecOps augmentée par l'IA

Document de travail (non codé) listant, feature par feature, ce qui existe déjà dans
`ai-devsecops-pipeline`, ce qui reste à faire parmi les idées discutées, et des pistes
supplémentaires observées dans les pipelines DevSecOps augmentées par l'IA en 2026.

Légende : ✅ fait · 🟡 partiel · ⬜ pas commencé

---

## 1. Fonctionnalités IA sur les vulnérabilités

| Feature | Statut | Détail |
|---|---|---|
| Triage/priorisation par contexte métier (API, données clients, facturation) | ✅ | `main.py` → Top 10 priorisé par impact métier dans `ai_security_report.md` |
| Filtrage doublons/faux positifs avec explication | 🟡 | Le rapport IA *mentionne* le bruit (section 4) en texte libre, mais ne produit pas de liste filtrée structurée (pas de champ "doublon de X" / "faux positif probable, car...") par finding |
| Génération de correctifs sur PR + vérification qu'elle n'introduit pas de nouvelle faille | ⬜ | Nécessite un déclencheur `pull_request`, un accès en écriture au code, et un re-scan de la PR patchée pour valider |
| Génération de tests unitaires ciblant chaque faille corrigée | ⬜ | Dépend de la feature précédente |
| Revue IA ciblée sur zones sensibles (auth, paiement, accès) ou sur le diff uniquement | ⬜ | Actuellement on scanne tout Juice Shop à chaque run ; pas de notion de "diff" ni de zones sensibles taguées |
| Rapports adaptés au lecteur (dev vs management/conformité) | ⬜ | Un seul rapport généré actuellement, pas de déclinaison par audience |
| Matrice de conformité (OWASP Top 10, référentiels) | ⬜ | À cadrer : valeur ajoutée réelle pour Voltéo à confirmer avant de coder |

## 2. Métriques et évaluation (Classique vs IA)

| Feature | Statut | Détail |
|---|---|---|
| Comparaison rapport classique (script) vs rapport LLM | ⬜ | C'est l'étape 4 prévue (`compare.py`), pas encore codée |
| Réduction du volume d'alertes (brut → après IA) | ⬜ | Nécessite que l'IA produise une liste *filtrée* exploitable (pas juste un texte), donc dépend du point "filtrage structuré" ci-dessus |
| Changement de priorité (nb d'alertes reclassées vs tri par sévérité brute) | ⬜ | Calculable dès que `compare.py` existe |
| Taux de doublons/faux positifs détectés | ⬜ | Idem, dépend d'une sortie IA structurée (JSON), pas seulement du Markdown actuel |
| Qualité des corrections IA (% de correctifs valides sur les High/Critical) | ⬜ | Dépend de la génération de correctifs (section 1) |
| Bilan critique honnête (limites, hallucinations, cas où l'IA n'aide pas) | 🟡 | Amorcé dans la section 4 du rapport actuel ("Bruit, doublons et limites"), mais jamais vérifié contre un cas réel d'hallucination |

## 3. Architecture pipeline, prompts et veille

| Feature | Statut | Détail |
|---|---|---|
| Versioning des prompts (comme du code) | ⬜ | Le prompt est actuellement en dur dans `build_prompt()` (`main.py`), pas isolé ni versionné séparément |
| RAG (contexte interne Voltéo, règles de codage, référentiels) | ⬜ | Piste d'amélioration/discussion plutôt qu'implémentation complète vu le temps disponible |
| Analyse concentrée sur les ajouts/diffs plutôt que sur tout le bruit | ⬜ | Changerait le déclencheur du workflow (`pull_request` + diff) |
| Veille (articles, retours d'expérience) | — | Hors code, à faire en continu |

## 4. Où on en est concrètement aujourd'hui

Le socle (point 1 de la recommandation) est fait : parsing des 5 outils → métriques
classiques → priorisation IA → rapport Markdown, intégré en CI (6ᵉ job GitHub Actions).
La "preuve scientifique" (point 2) reste à faire : c'est l'étape 4 (`compare.py`).
Rien du "bonus" (point 3 : correctifs, tests, RAG, matrice de conformité) n'est commencé.

## 5. Idées supplémentaires (pratiques observées dans les pipelines DevSecOps + IA)

Des pistes qui n'étaient pas dans le brainstorm initial, inspirées de ce qui se fait
réellement dans des outils comme Snyk DeepCode AI, GitHub Copilot Autofix, Semgrep
Assistant, Endor Labs ou ArmorCode :

- **Priorisation par exploitabilité réelle, pas que par sévérité CVSS.** Croiser les
  CVE trouvées avec le [catalogue CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
  (vulnérabilités activement exploitées dans la nature) et/ou un score EPSS
  (probabilité d'exploitation). Ça donne à l'IA un signal factuel en plus de son
  jugement, et c'est un bon exemple de "grounding" pour la soutenance (l'IA ne devine
  pas, elle a une donnée externe vérifiable).
- **Reachability analysis pour la SCA.** Beaucoup de CVE remontées par Trivy concernent
  des fonctions de librairies jamais appelées dans le code de l'appli. Vérifier (même
  grossièrement, via `grep` des imports/appels) si le code vulnérable est réellement
  utilisé permettrait de désescalader une partie du bruit "CRITICAL" — argument fort
  pour la section "réduction du bruit".
- **Validation des secrets détectés (actifs vs inertes).** Gitleaks remonte 225 alertes
  ici, en grande partie des secrets de test/mock. Des outils comme TruffleHog proposent
  une vérification *passive* (format-check / appel read-only à l'API du fournisseur) pour
  savoir si un secret est encore valide. Sans aller jusque-là, on peut au moins faire
  filtrer par l'IA "ce secret est dans `test/` → probablement un mock" vs "ce secret est
  dans `infrastructure/` → à traiter en urgence", ce qui est déjà en germe dans le Top 10
  généré.
- **Contexte de criticité métier déclaratif (mini-RAG sans base vectorielle).** Plutôt
  qu'un vrai pipeline RAG, un simple fichier `voltéo-asset-criticality.yml` listant les
  chemins/fichiers sensibles (`**/billing/**`, `**/auth/**`, `infrastructure/terraform/**`)
  avec leur niveau de criticité métier, injecté tel quel dans le prompt. Beaucoup moins
  cher à construire qu'un RAG complet, mais donne à l'IA un ancrage factuel au lieu de
  deviner l'impact métier depuis le seul nom de fichier — bon compromis coût/valeur pour
  le temps disponible.
- **Suivi de tendance entre runs (régression de findings).** Comparer le run courant au
  run précédent : nouvelles vulnérabilités apparues, vulnérabilités corrigées, vulnérabilités
  qui reviennent après un correctif (régression). Donne un argument "l'IA aide à suivre la
  trajectoire de sécurité dans le temps", pas juste un instantané.
- **Suivi coût/latence des appels LLM.** Logger tokens consommés + temps de réponse à
  chaque run (déjà disponible dans la réponse de l'API Gemini) pour alimenter directement
  la comparaison "coût/rapidité/fiabilité" demandée en section 2 du brainstorm — sinon ce
  chiffre devra être estimé a posteriori, ce qui est moins convaincant.
- **Vigilance sur l'injection de prompt via le contenu scanné.** Les descriptions de
  findings (messages Semgrep, titres Gitleaks, alertes ZAP) viennent de données externes
  non fiables — un attaquant pourrait en théorie glisser une instruction dans un commentaire
  de code ou un message de commit pour manipuler le LLM qui l'analyse ensuite. Même si le
  risque réel est faible ici (pas de données utilisateur tierces), le signaler et le traiter
  comme donnée (jamais comme instruction) dans le prompt est un point de rigueur académique
  intéressant à mentionner dans le bilan critique.
- **Gate de merge basé sur le risque métier IA, pas la sévérité brute.** Au lieu de
  bloquer sur "au moins un CRITICAL", bloquer sur "l'IA a classé au moins un finding en
  priorité 1 pour Voltéo" — illustre concrètement la différence de valeur entre les deux
  approches (classique vs IA) au niveau décision, pas juste au niveau rapport.

## 6. Ordre recommandé pour ne pas se disperser (repris du brainstorm, inchangé)

1. **Socle** (✅ fait) : JSON normalisés → triage/priorisation IA → rapport.
2. **Preuve scientifique** (à faire) : métriques Classique vs IA — réduction d'alertes,
   changements de priorité, limites/hallucinations (`compare.py`).
3. **Bonus à forte valeur ajoutée** (à discuter selon le temps restant d'ici fin
   janvier) : versioning des prompts, génération de correctifs + tests unitaires avec
   vérification de non-régression ; garder le RAG et la matrice de conformité comme
   piste de discussion pour la soutenance plutôt que comme code à livrer.

## 7. Veille / Références

Recherche faite le 2026-12-15, pour appuyer la section 5 et alimenter la bibliographie
du rapport académique. À vérifier/recouper avant citation finale (certaines sources
sont des pages vendeur, signalé le cas échéant).

**Triage IA de findings SAST (réduction du bruit / faux positifs)**
- SastAI (Red Hat + NVIDIA) — système agentique avec RAG + recherche sémantique de
  code pour enquêter sur chaque alerte (code, CWE, rapports passés) ; ~70-80% de bruit
  de base cité, +10% de gain vs. baseline sans pattern learning.
  [developers.redhat.com](https://developers.redhat.com/articles/2026/06/24/harvesting-security-logic-llm)
- ZeroFalse — fournit au LLM le code de l'alerte + le dataflow + le contexte CWE
  spécifique ; montre qu'un prompt générique avec un gros modèle généraliste
  (gemini-2.5-pro) performe mal (F1=0.37) sans ce contexte ciblé.
  [arxiv.org/html/2510.02534v1](https://arxiv.org/html/2510.02534v1)
- "Sifting the Noise" — agents LLM réduisant un taux de faux positifs de 92% à 6,3%
  dans la meilleure configuration sur OWASP Benchmark ; résultat très dépendant du
  modèle utilisé, crypto/policy restent difficiles.
  [arxiv.org/pdf/2601.22952](https://arxiv.org/pdf/2601.22952)
- "What Alert Counts Hide" (MDPI, 2026) — triage LLM d'alertes de scanners en pipeline
  DevSecOps, proche de notre cas d'usage ; seul un modèle avec raisonnement explicite a
  retiré des faux positifs sans perte de vrais positifs. Code et données ouverts.
  [mdpi.com/2079-9292/15/24/5790](https://www.mdpi.com/2079-9292/15/24/5790)
- "AI Slop and Hallucinations in Vulnerability Assessment" — survey 2026 sur les
  rapports IA fluides mais sémantiquement faux ou sans ancrage exécutable ; justifie de
  garder une section "limites/hallucinations" critique dans le rapport.
  [arxiv.org/pdf/2608.25667](https://arxiv.org/pdf/2608.25667)

**Génération de correctifs automatiques (produits existants, à citer avec prudence — claims vendeur)**
- GitHub Copilot Autofix — patchs générés sur les alertes CodeQL directement dans la
  PR ; 3x plus rapide avec suggestion (claim GitHub), 90% des types d'alertes couverts.
- Snyk DeepCode AI / Agent Fix — génère ET valide ses propres correctifs avant de les
  présenter au développeur.
- Semgrep Assistant — autofix déterministe (`fix:` des règles) + IA pour les cas
  complexes, PR en brouillon pour revue humaine.
  [OWASP DevSecOps Guideline](https://owasp.github.io/DevSecOpsGuideline/2-Process/2-2-Develop/2-2-2-IDE-and-AI-assisted-development/)

**Priorisation par exploitabilité réelle (reachability, EPSS, KEV)**
- SonarQube, GitLab Ultimate, Black Duck proposent désormais une reachability analysis
  native (couverture de langages variable) ; consensus : ça complète CVSS/EPSS/KEV, ça
  ne les remplace pas — "non-reachable" ne veut pas dire "sans risque".
  [SonarSource](https://www.sonarsource.com/blog/vulnerability-reachability-is-now-available-in-sonarqube/) ·
  [OX Security](https://www.ox.security/academy/code-security/vulnerability-prioritization-beyond-cvss-epss-kev-and-reachability/)
- À nuancer : le catalogue CISA KEV ne couvre qu'environ 1,4% de toutes les CVE
  (signal fort quand il matche, mais faible en volume).
- CAPE — framework de recherche qui enrichit chaque CVE avec des preuves spécifiques au
  déploiement (reachability, centralité, exploitabilité).
  [arxiv.org/pdf/2610.13071](https://arxiv.org/pdf/2610.13071)
