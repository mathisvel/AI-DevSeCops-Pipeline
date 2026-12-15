"""
Point d'entrée de l'analyse IA du pipeline DevSecOps (contexte Voltéo Mobilité).

Étapes :
  1. Centralise/normalise les 5 rapports bruts via parser.py.
  2. Calcule des métriques brutes (classiques) pour la comparaison classique vs IA.
  3. Envoie un échantillon priorisé des vulnérabilités à Gemini.
  4. Écrit le rapport final en Markdown.
"""

import json
import os
import sys
from collections import Counter
from pathlib import Path

import parser as report_parser

REPO_ROOT = Path(__file__).resolve().parent.parent
NORMALIZED_FILE = REPO_ROOT / "reports" / "normalized_findings.json"
REPORT_FILE = REPO_ROOT / "reports" / "ai_security_report.md"

GEMINI_MODEL = "gemini-3.5-flash-lite"
MAX_SAMPLE_SIZE = 80

# Du plus critique au moins critique ; tout le reste est traité comme "UNKNOWN".
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]


def normalize_severity(raw_severity):
    severity = (raw_severity or "UNKNOWN").strip().upper()
    return severity if severity in SEVERITY_ORDER else "UNKNOWN"


def load_normalized_findings():
    """Lance parser.py puis recharge le JSON normalisé qu'il produit."""
    report_parser.main()
    with open(NORMALIZED_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def compute_metrics(findings):
    """Métriques brutes classiques : total, répartition par outil et par sévérité."""
    by_tool = Counter(f["tool"] for f in findings)
    by_severity = Counter(normalize_severity(f.get("severity")) for f in findings)

    return {
        "total": len(findings),
        "by_tool": dict(sorted(by_tool.items(), key=lambda kv: kv[1], reverse=True)),
        "by_severity": {
            sev: by_severity[sev] for sev in SEVERITY_ORDER if by_severity.get(sev)
        },
    }


def build_prioritized_sample(findings, max_items=MAX_SAMPLE_SIZE):
    """
    Échantillon priorisé envoyé à l'IA : triée par sévérité décroissante
    (CRITICAL > HIGH > ... > UNKNOWN), puis tronquée pour rester dans un
    budget de prompt raisonnable.
    """
    ranked = sorted(
        findings,
        key=lambda f: SEVERITY_ORDER.index(normalize_severity(f.get("severity"))),
    )
    return ranked[:max_items]


def build_prompt(sample, metrics):
    context = (
        "Tu es un analyste cybersécurité qui appuie l'équipe DevSecOps de "
        "**Voltéo Mobilité**, une plateforme de mobilité partagée exposant des API "
        "publiques, gérant des données clients (profils, trajets, géolocalisation) "
        "et traitant de la facturation/paiement. L'application analysée est "
        "OWASP Juice Shop, utilisée ici comme cible d'entraînement DevSecOps."
    )

    metrics_summary = (
        f"- Total d'alertes brutes (5 outils cumulés) : {metrics['total']}\n"
        f"- Répartition par outil : {json.dumps(metrics['by_tool'], ensure_ascii=False)}\n"
        f"- Répartition par sévérité : {json.dumps(metrics['by_severity'], ensure_ascii=False)}"
    )

    sample_json = json.dumps(sample, ensure_ascii=False, indent=2)

    instructions = (
        "Produis un rapport en Markdown structuré avec exactement ces 4 sections :\n\n"
        "## 1. Synthèse exécutive\n"
        "Résumé de la posture de sécurité en 5-8 lignes, compréhensible par un "
        "décideur non technique chez Voltéo Mobilité.\n\n"
        "## 2. Top 10 priorisé (impact métier)\n"
        "Les 10 vulnérabilités les plus critiques pour Voltéo Mobilité, classées "
        "selon l'impact métier réel (exposition des API, des données clients, "
        "de la facturation/paiement) et non la seule sévérité technique brute. "
        "Pour chaque entrée : titre, outil source, sévérité, pourquoi c'est "
        "prioritaire pour ce métier précis.\n\n"
        "## 3. Plan de remédiation\n"
        "Pour chaque faille critique du Top 10, une action de remédiation "
        "concrète et actionnable (pas générique).\n\n"
        "## 4. Bruit, doublons et limites\n"
        "Analyse du bruit/des doublons probables entre outils (ex. une même "
        "faille remontée par plusieurs scanners), et limites de cette analyse "
        "(échantillonnage, absence de contexte runtime, etc.)."
    )

    return (
        f"{context}\n\n"
        f"### Métriques classiques (tri par sévérité brute, sans déduplication)\n"
        f"{metrics_summary}\n\n"
        f"### Échantillon priorisé des vulnérabilités ({len(sample)} sur "
        f"{metrics['total']} au total, les plus sévères en premier)\n"
        f"```json\n{sample_json}\n```\n\n"
        f"{instructions}"
    )


def call_gemini(prompt):
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        sys.exit(
            "[ERREUR] La variable d'environnement GEMINI_API_KEY est absente. "
            "Définis-la (ex: export GEMINI_API_KEY=... en local, ou secrets.GEMINI_API_KEY "
            "dans le workflow GitHub Actions) avant de relancer ce script."
        )

    from google import genai

    client = genai.Client(api_key=api_key)
    response = client.models.generate_content(model=GEMINI_MODEL, contents=prompt)
    return response.text


def write_report(ai_text, metrics):
    REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)

    header = (
        "# Rapport d'analyse IA — Sécurité Voltéo Mobilité (base OWASP Juice Shop)\n\n"
        f"*Généré automatiquement par `ai_analyzer/main.py` via {GEMINI_MODEL}.*\n\n"
        "## Métriques classiques brutes\n\n"
        f"- **Total d'alertes brutes** : {metrics['total']}\n"
        f"- **Par outil** :\n"
        + "\n".join(f"  - {tool} : {count}" for tool, count in metrics["by_tool"].items())
        + "\n"
        f"- **Par sévérité** :\n"
        + "\n".join(f"  - {sev} : {count}" for sev, count in metrics["by_severity"].items())
        + "\n\n---\n\n"
    )

    REPORT_FILE.write_text(header + ai_text.strip() + "\n", encoding="utf-8")
    print(f"Rapport IA écrit dans {REPORT_FILE}")


def main():
    findings = load_normalized_findings()
    metrics = compute_metrics(findings)
    print(f"Métriques classiques : {json.dumps(metrics, ensure_ascii=False)}")

    sample = build_prioritized_sample(findings)
    prompt = build_prompt(sample, metrics)

    ai_text = call_gemini(prompt)
    write_report(ai_text, metrics)


if __name__ == "__main__":
    main()
