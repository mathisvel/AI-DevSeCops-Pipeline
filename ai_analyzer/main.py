"""
Point d'entrée de l'analyse IA du pipeline DevSecOps (contexte Voltéo Mobilité).

Étapes :
  1. Centralise/normalise les 5 rapports bruts via parser.py.
  2. Calcule des métriques brutes (classiques) pour la comparaison classique vs IA.
  3. Envoie un échantillon priorisé des vulnérabilités à Gemini, qui répond en
     JSON structuré (pas du texte libre) pour rester exploitable par compare.py
     et vérifiable (chaque élément référence un `finding_id` réel).
  4. Écrit le rapport final en Markdown + les données structurées en JSON.
"""

import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

import criticality
import parser as report_parser

REPO_ROOT = Path(__file__).resolve().parent.parent
NORMALIZED_FILE = REPO_ROOT / "reports" / "normalized_findings.json"
REPORT_FILE = REPO_ROOT / "reports" / "ai_security_report.md"
AI_FINDINGS_FILE = REPO_ROOT / "reports" / "ai_findings.json"

GEMINI_MODEL = "gemini-3.5-flash-lite"
MAX_SAMPLE_SIZE = 80

# Le prompt est versionné comme du code dans ai_analyzer/prompts/ : chaque
# évolution notable crée un nouveau fichier (triage_v2.md, ...) plutôt que
# d'écraser le précédent, pour pouvoir tracer l'impact d'un changement de
# prompt sur les résultats (cf. docs/pistes-amelioration-ia.md, section 3).
PROMPT_VERSION = "triage_v1"
PROMPT_TEMPLATE_FILE = REPO_ROOT / "ai_analyzer" / "prompts" / f"{PROMPT_VERSION}.md"

# Du plus critique au moins critique ; tout le reste est traité comme "UNKNOWN".
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]

# Schéma de la réponse structurée demandée à Gemini. Chaque référence à un
# finding se fait par `finding_id` (id stable calculé par parser.py), jamais
# en répétant titre/outil/sévérité : ça évite que le modèle les déforme, et
# ça permet de vérifier après coup que l'id existe vraiment dans l'échantillon
# envoyé (anti-hallucination, cf. littérature "AI slop" citée dans docs/).
RESPONSE_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "executive_summary": {"type": "STRING"},
        "top10": {
            "type": "ARRAY",
            "items": {
                "type": "OBJECT",
                "properties": {
                    "rank": {"type": "INTEGER"},
                    "finding_id": {"type": "STRING"},
                    "business_reason": {"type": "STRING"},
                },
                "required": ["rank", "finding_id", "business_reason"],
            },
        },
        "remediation_plan": {
            "type": "ARRAY",
            "items": {
                "type": "OBJECT",
                "properties": {
                    "finding_id": {"type": "STRING"},
                    "action": {"type": "STRING"},
                },
                "required": ["finding_id", "action"],
            },
        },
        "noise_analysis": {
            "type": "OBJECT",
            "properties": {
                "duplicate_groups": {
                    "type": "ARRAY",
                    "items": {
                        "type": "OBJECT",
                        "properties": {
                            "finding_ids": {"type": "ARRAY", "items": {"type": "STRING"}},
                            "reason": {"type": "STRING"},
                        },
                        "required": ["finding_ids", "reason"],
                    },
                },
                "likely_false_positives": {
                    "type": "ARRAY",
                    "items": {
                        "type": "OBJECT",
                        "properties": {
                            "finding_id": {"type": "STRING"},
                            "reason": {"type": "STRING"},
                        },
                        "required": ["finding_id", "reason"],
                    },
                },
                "limitations": {"type": "STRING"},
            },
            "required": ["duplicate_groups", "likely_false_positives", "limitations"],
        },
    },
    "required": ["executive_summary", "top10", "remediation_plan", "noise_analysis"],
}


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
    template = PROMPT_TEMPLATE_FILE.read_text(encoding="utf-8")

    metrics_summary = (
        f"- Total d'alertes brutes (5 outils cumulés) : {metrics['total']}\n"
        f"- Répartition par outil : {json.dumps(metrics['by_tool'], ensure_ascii=False)}\n"
        f"- Répartition par sévérité : {json.dumps(metrics['by_severity'], ensure_ascii=False)}"
    )

    return template.format(
        metrics_summary=metrics_summary,
        sample_count=len(sample),
        total_count=metrics["total"],
        sample_json=json.dumps(sample, ensure_ascii=False, indent=2),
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
    from google.genai import types
    from google.genai.errors import ServerError

    client = genai.Client(api_key=api_key)
    config = types.GenerateContentConfig(
        response_mime_type="application/json",
        response_schema=RESPONSE_SCHEMA,
    )

    # L'API Gemini renvoie régulièrement des 503 "high demand" transitoires
    # (observé en conditions réelles pendant les tests de ce script) : on
    # retente quelques fois avant d'abandonner.
    max_attempts = 6
    t0 = time.time()
    for attempt in range(1, max_attempts + 1):
        try:
            response = client.models.generate_content(
                model=GEMINI_MODEL, contents=prompt, config=config
            )
            usage = response.usage_metadata
            usage_info = {
                "prompt_tokens": usage.prompt_token_count,
                "response_tokens": usage.candidates_token_count,
                "total_tokens": usage.total_token_count,
                "elapsed_seconds": round(time.time() - t0, 1),
                "attempts": attempt,
            }
            return json.loads(response.text), usage_info
        except ServerError as e:
            if attempt == max_attempts:
                raise
            wait = min(15 * attempt, 60)
            print(f"[!] Gemini indisponible (tentative {attempt}/{max_attempts}: {e}). Nouvelle tentative dans {wait}s...")
            time.sleep(wait)


def validate_ai_output(ai_data, sample):
    """
    Vérifie que chaque finding_id référencé par l'IA existe bien dans
    l'échantillon envoyé. Retourne la liste des ids inventés (hallucinés) sans
    les cacher : ils doivent rester visibles dans le rapport plutôt que d'être
    corrigés silencieusement.
    """
    valid_ids = {f["id"] for f in sample}
    referenced_ids = set()

    for item in ai_data.get("top10", []):
        referenced_ids.add(item.get("finding_id"))
    for item in ai_data.get("remediation_plan", []):
        referenced_ids.add(item.get("finding_id"))
    noise = ai_data.get("noise_analysis", {})
    for group in noise.get("duplicate_groups", []):
        referenced_ids.update(group.get("finding_ids", []))
    for fp in noise.get("likely_false_positives", []):
        referenced_ids.add(fp.get("finding_id"))

    return sorted(referenced_ids - valid_ids - {None})


def render_markdown(ai_data, metrics, lookup, hallucinated_ids, usage_info):
    def describe(finding_id):
        f = lookup.get(finding_id)
        if f is None:
            return f"⚠️ `{finding_id}` (id inconnu, probable hallucination IA)"
        return f"**{f['title']}** (outil : {f['tool']}, sévérité : {f['severity']}, {f['location']})"

    lines = [
        "# Rapport d'analyse IA — Sécurité Voltéo Mobilité (base OWASP Juice Shop)",
        "",
        f"*Généré automatiquement par `ai_analyzer/main.py` via {GEMINI_MODEL} "
        f"(prompt `{PROMPT_VERSION}`).*",
        "",
        f"*Appel IA : {usage_info['total_tokens']} tokens "
        f"({usage_info['prompt_tokens']} entrée / {usage_info['response_tokens']} sortie), "
        f"{usage_info['elapsed_seconds']}s, {usage_info['attempts']} tentative(s).*",
        "",
        "## Métriques classiques brutes",
        "",
        f"- **Total d'alertes brutes** : {metrics['total']}",
        "- **Par outil** :",
        *(f"  - {tool} : {count}" for tool, count in metrics["by_tool"].items()),
        "- **Par sévérité** :",
        *(f"  - {sev} : {count}" for sev, count in metrics["by_severity"].items()),
        "",
        "---",
        "",
        "## 1. Synthèse exécutive",
        ai_data["executive_summary"],
        "",
        "## 2. Top 10 priorisé (impact métier)",
        "",
    ]

    for item in sorted(ai_data.get("top10", []), key=lambda i: i.get("rank", 0)):
        lines.append(f"{item.get('rank', '?')}. {describe(item.get('finding_id'))}")
        lines.append(f"   - *Impact métier :* {item.get('business_reason', '')}")

    lines += ["", "## 3. Plan de remédiation", ""]
    for item in ai_data.get("remediation_plan", []):
        lines.append(f"- {describe(item.get('finding_id'))}")
        lines.append(f"  - *Action :* {item.get('action', '')}")

    lines += ["", "## 4. Bruit, doublons et limites", ""]
    noise = ai_data.get("noise_analysis", {})

    lines.append("**Doublons identifiés entre outils :**")
    for group in noise.get("duplicate_groups", []):
        ids = ", ".join(describe(i) for i in group.get("finding_ids", []))
        lines.append(f"- {ids}")
        lines.append(f"  - *Raison :* {group.get('reason', '')}")

    lines.append("")
    lines.append("**Faux positifs probables :**")
    for fp in noise.get("likely_false_positives", []):
        lines.append(f"- {describe(fp.get('finding_id'))}")
        lines.append(f"  - *Raison :* {fp.get('reason', '')}")

    lines += ["", "**Limites de l'analyse :**", noise.get("limitations", "")]

    if hallucinated_ids:
        lines += [
            "",
            "**⚠️ Avertissement qualité :**",
            f"L'IA a référencé {len(hallucinated_ids)} id(s) absent(s) de "
            f"l'échantillon envoyé (hallucination probable) : "
            f"{', '.join(hallucinated_ids)}.",
        ]

    return "\n".join(lines) + "\n"


def write_outputs(ai_data, metrics, sample, hallucinated_ids, usage_info):
    lookup = {f["id"]: f for f in sample}

    REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)
    REPORT_FILE.write_text(
        render_markdown(ai_data, metrics, lookup, hallucinated_ids, usage_info),
        encoding="utf-8",
    )
    print(f"Rapport IA écrit dans {REPORT_FILE}")

    AI_FINDINGS_FILE.write_text(
        json.dumps(
            {
                "model": GEMINI_MODEL,
                "prompt_version": PROMPT_VERSION,
                "usage": usage_info,
                "sample_ids": [f["id"] for f in sample],
                "hallucinated_ids": hallucinated_ids,
                "ai_data": ai_data,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    print(f"Données IA structurées écrites dans {AI_FINDINGS_FILE}")


def main():
    findings = load_normalized_findings()
    metrics = compute_metrics(findings)
    print(f"Métriques classiques : {json.dumps(metrics, ensure_ascii=False)}")

    sample = build_prioritized_sample(findings)
    criticality.annotate_findings(sample)
    prompt = build_prompt(sample, metrics)

    ai_data, usage_info = call_gemini(prompt)
    print(f"Appel IA : {json.dumps(usage_info, ensure_ascii=False)}")
    hallucinated_ids = validate_ai_output(ai_data, sample)
    if hallucinated_ids:
        print(f"[!] Ids hallucinés détectés : {hallucinated_ids}")

    write_outputs(ai_data, metrics, sample, hallucinated_ids, usage_info)


if __name__ == "__main__":
    main()
