"""
Compare une priorisation "classique" (tri par sévérité brute + déduplication
simple par titre, aucune compréhension métier) à la priorisation produite par
l'IA (ai_findings.json, généré par main.py).

But : fournir des métriques chiffrées pour le rapport académique (section
"Classique vs IA"), pas une fonctionnalité du pipeline en production.
"""

import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
NORMALIZED_FILE = REPO_ROOT / "reports" / "normalized_findings.json"
AI_FINDINGS_FILE = REPO_ROOT / "reports" / "ai_findings.json"
COMPARISON_REPORT_FILE = REPO_ROOT / "reports" / "comparison_report.md"

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]


def normalize_severity(raw_severity):
    severity = (raw_severity or "UNKNOWN").strip().upper()
    return severity if severity in SEVERITY_ORDER else "UNKNOWN"


def load_findings():
    if not NORMALIZED_FILE.exists():
        raise SystemExit(
            f"[ERREUR] {NORMALIZED_FILE} introuvable. Lance d'abord "
            f"`python3 ai_analyzer/main.py` (ou parser.py) pour le générer."
        )
    with open(NORMALIZED_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def load_ai_output():
    if not AI_FINDINGS_FILE.exists():
        raise SystemExit(
            f"[ERREUR] {AI_FINDINGS_FILE} introuvable. Lance d'abord "
            f"`python3 ai_analyzer/main.py` pour générer l'analyse IA."
        )
    with open(AI_FINDINGS_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def classic_prioritization(findings):
    """
    Priorisation "classique" : tri par sévérité technique brute, puis
    déduplication simple par titre exact (ex. la même CVE remontée par
    plusieurs scanners ne compte qu'une fois). Aucune compréhension du
    contexte métier.
    """
    ranked = sorted(
        findings,
        key=lambda f: SEVERITY_ORDER.index(normalize_severity(f.get("severity"))),
    )

    seen_titles = set()
    deduped = []
    for f in ranked:
        if f["title"] in seen_titles:
            continue
        seen_titles.add(f["title"])
        deduped.append(f)

    return deduped


def compute_comparison(findings, ai_data):
    lookup_by_id = {f["id"]: f for f in findings}

    deduped = classic_prioritization(findings)
    classic_top10 = deduped[:10]
    classic_top10_ids = {f["id"] for f in classic_top10}

    valid_ids = set(lookup_by_id)
    ai_top10_raw = ai_data["ai_data"].get("top10", [])
    ai_top10_ids = {
        item["finding_id"] for item in ai_top10_raw if item.get("finding_id") in valid_ids
    }

    noise = ai_data["ai_data"].get("noise_analysis", {})
    duplicate_groups = noise.get("duplicate_groups", [])
    false_positives = noise.get("likely_false_positives", [])

    ai_duplicates_removed = sum(max(len(g.get("finding_ids", [])) - 1, 0) for g in duplicate_groups)
    ai_false_positives = len({fp.get("finding_id") for fp in false_positives if fp.get("finding_id") in valid_ids})

    overlap_ids = classic_top10_ids & ai_top10_ids

    # Findings promus par l'IA dans son Top 10 alors que leur sévérité
    # technique brute ne les aurait pas placés dans le Top 10 classique.
    promoted = [
        lookup_by_id[fid]
        for fid in ai_top10_ids
        if fid not in classic_top10_ids
    ]
    # Findings du Top 10 classique (sévérité technique la plus haute) que
    # l'IA n'a pas retenus dans son propre Top 10 priorisé métier.
    demoted = [
        lookup_by_id[fid]
        for fid in classic_top10_ids
        if fid not in ai_top10_ids
    ]

    return {
        "total_raw": len(findings),
        "classic_after_dedup": len(deduped),
        "classic_duplicates_removed": len(findings) - len(deduped),
        "ai_duplicates_removed": ai_duplicates_removed,
        "ai_false_positives_flagged": ai_false_positives,
        "ai_hallucinated_ids": ai_data.get("hallucinated_ids", []),
        "classic_top10": classic_top10,
        "ai_top10_ids": ai_top10_ids,
        "overlap_count": len(overlap_ids),
        "overlap_ratio": len(overlap_ids) / len(classic_top10_ids) if classic_top10_ids else 0,
        "promoted": promoted,
        "demoted": demoted,
    }


def render_report(result):
    lines = [
        "# Comparaison priorisation Classique vs IA",
        "",
        "*Généré par `ai_analyzer/compare.py`. Document d'analyse pour le rapport "
        "académique, ne fait pas partie du pipeline de décision en production.*",
        "",
        "## Méthodologie",
        "",
        "- **Classique** : tri par sévérité technique brute (CRITICAL > HIGH > "
        "MEDIUM > LOW > UNKNOWN) + déduplication simple par titre exact. Aucune "
        "compréhension du contexte métier Voltéo Mobilité.",
        "- **IA** : priorisation par impact métier (API, données clients, "
        "facturation) produite par Gemini dans `ai_security_report.md` / "
        "`ai_findings.json`.",
        "",
        "## Réduction du bruit",
        "",
        f"- Alertes brutes totales : **{result['total_raw']}**",
        f"- Après déduplication classique (par titre) : **{result['classic_after_dedup']}** "
        f"({result['classic_duplicates_removed']} doublons retirés)",
        f"- Doublons identifiés par l'IA (inter-outils, avec justification) : "
        f"**{result['ai_duplicates_removed']}**",
        f"- Faux positifs probables signalés par l'IA : "
        f"**{result['ai_false_positives_flagged']}**",
        "",
        "## Recouvrement des Top 10",
        "",
        f"- Éléments communs entre le Top 10 classique et le Top 10 IA : "
        f"**{result['overlap_count']}/10** "
        f"(taux de recouvrement : {result['overlap_ratio']:.0%})",
        "",
        "### Promus par l'IA (absents du Top 10 classique, retenus par l'IA pour impact métier)",
        "",
    ]

    if result["promoted"]:
        for f in result["promoted"]:
            lines.append(f"- **{f['title']}** (outil : {f['tool']}, sévérité brute : {f['severity']})")
    else:
        lines.append("*(aucun)*")

    lines += [
        "",
        "### Démis par l'IA (présents dans le Top 10 classique par sévérité brute, absents du Top 10 IA)",
        "",
    ]
    if result["demoted"]:
        for f in result["demoted"]:
            lines.append(f"- **{f['title']}** (outil : {f['tool']}, sévérité brute : {f['severity']})")
    else:
        lines.append("*(aucun)*")

    lines += [
        "",
        "## Limites de cette comparaison",
        "",
        "- La déduplication classique ne regroupe que les titres strictement "
        "identiques ; elle rate les doublons sémantiques (même faille, titre "
        "différent) que l'IA peut repérer.",
        "- \"Faux positif\" ici veut dire *signalé comme tel par l'IA*, pas "
        "vérifié manuellement : pas de garantie que l'IA ait raison.",
    ]
    if result["ai_hallucinated_ids"]:
        lines.append(
            f"- ⚠️ L'IA a référencé {len(result['ai_hallucinated_ids'])} id(s) "
            f"inexistant(s) dans cette analyse (hallucination) — exclus du calcul "
            f"de recouvrement ci-dessus : {', '.join(result['ai_hallucinated_ids'])}."
        )

    return "\n".join(lines) + "\n"


def main():
    findings = load_findings()
    ai_data = load_ai_output()
    result = compute_comparison(findings, ai_data)

    report = render_report(result)
    COMPARISON_REPORT_FILE.write_text(report, encoding="utf-8")
    print(f"Rapport de comparaison écrit dans {COMPARISON_REPORT_FILE}")
    print(
        f"Recouvrement Top 10 : {result['overlap_count']}/10 "
        f"({result['overlap_ratio']:.0%})"
    )


if __name__ == "__main__":
    main()
