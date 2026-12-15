import hashlib
import json
from pathlib import Path

# Chemins ancrés sur la racine du repo (parent de ce fichier), pas sur le
# répertoire courant : le script peut être lancé depuis la racine (CI,
# "python3 ai_analyzer/main.py") ou depuis ai_analyzer/ (tests locaux).
REPO_ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = REPO_ROOT / "reports" / "raw"
OUTPUT_FILE = REPO_ROOT / "reports" / "normalized_findings.json"

def load_json(filename):
    path = RAW_DIR / filename
    if not path.exists():
        print(f"[!] Fichier introuvable : {path}")
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def parse_gitleaks():
    data = load_json("gitleaks-report.json")
    findings = []
    if isinstance(data, list):
        for item in data:
            findings.append({
                "tool": "Gitleaks (Secret Scanning)",
                "title": item.get("Description", "Secret détecté"),
                "severity": "HIGH",  # Un secret exposé est toujours élevé
                "location": f"{item.get('File', 'inconnu')}:{item.get('StartLine', '?')}",
                "description": f"Règle déclenchée : {item.get('RuleID', 'N/A')}"
            })
    return findings

def parse_semgrep():
    data = load_json("semgrep-report.json")
    findings = []
    if data and "results" in data:
        for item in data["results"]:
            extra = item.get("extra", {})
            findings.append({
                "tool": "Semgrep (SAST)",
                "title": item.get("check_id", "Faille SAST"),
                "severity": extra.get("severity", "MEDIUM").upper(),
                "location": f"{item.get('path', 'inconnu')}:{item.get('start', {}).get('line', '?')}",
                "description": extra.get("message", "")[:300]
            })
    return findings

def parse_trivy(filename, tool_label):
    data = load_json(filename)
    findings = []
    if data and "Results" in data:
        for result in data["Results"]:
            target = result.get("Target", "inconnu")

            for vuln in result.get("Vulnerabilities") or []:
                findings.append({
                    "tool": tool_label,
                    "title": f"{vuln.get('VulnerabilityID')} - {vuln.get('PkgName')}",
                    "severity": vuln.get("Severity", "UNKNOWN").upper(),
                    "location": target,
                    "description": (vuln.get("Title") or vuln.get("Description", ""))[:300]
                })

            # Résultat de type "secret" (ex: trivy fs sur des fichiers sources)
            for secret in result.get("Secrets") or []:
                findings.append({
                    "tool": f"{tool_label} - Secret",
                    "title": secret.get("Title", secret.get("RuleID", "Secret détecté")),
                    "severity": secret.get("Severity", "UNKNOWN").upper(),
                    "location": f"{target}:{secret.get('StartLine', '?')}",
                    "description": f"Règle déclenchée : {secret.get('RuleID', 'N/A')} ({secret.get('Category', 'N/A')})"
                })

            # Résultat de type "misconfiguration" (ex: fichiers IaC scannés par trivy fs)
            for misconf in result.get("Misconfigurations") or []:
                findings.append({
                    "tool": f"{tool_label} - Misconfig",
                    "title": misconf.get("Title", misconf.get("ID", "Mauvaise configuration")),
                    "severity": misconf.get("Severity", "UNKNOWN").upper(),
                    "location": target,
                    "description": (misconf.get("Description") or misconf.get("Message", ""))[:300]
                })
    return findings

def parse_zap():
    # Avec `download-artifact` + merge-multiple: true, le fichier atterrit
    # directement dans RAW_DIR ("report_json.json"). On garde en repli
    # l'ancien layout en sous-dossier (tests locaux / autres modes de
    # téléchargement) pour ne pas casser le parsing si l'un des deux change.
    data = load_json("report_json.json")
    if data is None:
        data = load_json("zap-dast-report/report_json.json")
    findings = []
    if data and "site" in data:
        for site in data["site"]:
            for alert in site.get("alerts", []):
                # ZAP renvoie souvent "Medium (High)", on garde juste le premier mot
                risk = alert.get("riskdesc", "LOW").split(" ")[0].upper()
                findings.append({
                    "tool": "OWASP ZAP (DAST)",
                    "title": alert.get("name", "Alerte DAST"),
                    "severity": risk,
                    "location": site.get("@name", "http://localhost:3000"),
                    "description": alert.get("desc", "").replace("<p>", "").replace("</p>", "")[:300]
                })
    return findings

def assign_ids(findings):
    """
    Id stable par finding (hash de tool+title+location), pour pouvoir relier
    sans ambiguïté un finding référencé par l'IA (ex. dans le Top 10) à son
    entrée d'origine, et détecter si l'IA invente un id qui n'existe pas.
    """
    for finding in findings:
        raw = f"{finding['tool']}|{finding['title']}|{finding['location']}"
        finding["id"] = hashlib.sha1(raw.encode("utf-8")).hexdigest()[:10]
    return findings

def main():
    all_findings = []
    all_findings.extend(parse_gitleaks())
    all_findings.extend(parse_semgrep())
    all_findings.extend(parse_trivy("trivy-fs-report.json", "Trivy FS (SCA)"))
    all_findings.extend(parse_trivy("trivy-image-report.json", "Trivy Image (Container)"))
    all_findings.extend(parse_zap())
    assign_ids(all_findings)

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(all_findings, f, indent=2, ensure_ascii=False)

    print(f"Centralisation terminée : {len(all_findings)} vulnérabilités brutes enregistrées dans {OUTPUT_FILE}")

    # Petit résumé par outil
    stats = {}
    for f in all_findings:
        stats[f["tool"]] = stats.get(f["tool"], 0) + 1
    for tool, count in stats.items():
        print(f"   - {tool} : {count}")

if __name__ == "__main__":
    main()