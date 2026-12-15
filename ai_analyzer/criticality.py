"""
Mini-RAG déclaratif : annote chaque finding avec une criticité métier
(business_criticality) déduite de asset_criticality.yml, plutôt que de
laisser le LLM deviner l'impact métier depuis le seul chemin de fichier.
"""

import fnmatch
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
CRITICALITY_FILE = REPO_ROOT / "ai_analyzer" / "asset_criticality.yml"


def load_criticality_map():
    with open(CRITICALITY_FILE, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    return data.get("criticality", [])


def _path_part(location):
    """`location` vaut "chemin:ligne" (fichiers) ou une URL (ZAP) ; on ne
    garde que la partie chemin pour le matching de motifs."""
    return location.split(":")[0] if location else ""


def match_criticality(location, criticality_map):
    path = _path_part(location)
    for entry in criticality_map:
        if fnmatch.fnmatch(path, entry["pattern"]):
            return entry["level"], entry["reason"].strip()
    return "UNKNOWN", ""


def annotate_findings(findings, criticality_map=None):
    """Ajoute business_criticality / business_criticality_reason à chaque
    finding, en place. Retourne la liste pour chaînage."""
    criticality_map = criticality_map or load_criticality_map()
    for f in findings:
        level, reason = match_criticality(f.get("location", ""), criticality_map)
        f["business_criticality"] = level
        f["business_criticality_reason"] = reason
    return findings
