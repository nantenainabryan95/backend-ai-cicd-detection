"""Scénario réel avec fichiers inertes, jamais exécutés : vulnerable puis fixed.

Sur le serveur : sudo python3 /srv/vulnscan/current/deploy/demo.py vulnerable
Le scénario vulnérable sort avec le code 1 lorsque le gate bloque correctement.
"""
import json
from pathlib import Path
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

scenario = sys.argv[1] if len(sys.argv) == 2 else ""
if scenario not in ("vulnerable", "fixed"):
    raise SystemExit("Usage: demo.py vulnerable|fixed")
base = "http://127.0.0.1:8088/api"
credentials = json.loads(Path("/srv/vulnscan/access.json").read_text())
token = None


def call(method, route, data=None, form=False):
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    body = None
    if data is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
        body = (urllib.parse.urlencode(data) if form else json.dumps(data)).encode()
    req = urllib.request.Request(base + route, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=1200) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, json.load(error)


status, login = call("POST", "/auth/login", {"username": "luckynfinite", "password": credentials["luckynfinite"]}, form=True)
assert status == 200, (status, "Connexion impossible")
token = login["access_token"]
status, projects = call("GET", "/projects")
assert status == 200
project = next((p for p in projects if p["name"] == "Démo CI/CD — code inerte"), None)
if project is None:
    status, project = call("POST", "/projects", {"name": "Démo CI/CD — code inerte", "repository_url": "https://github.com/nantenainabryan95/backend-ai-cicd-detection"})
    assert status == 200, (status, project)
status, _ = call("PUT", f"/projects/{project['id']}/quality-gate/settings", {"max_critical": 0, "max_high": 0})
assert status == 200
status, login = call("POST", "/auth/login", {"username": "jenkins", "password": credentials["jenkins"]}, form=True)
assert status == 200
token = login["access_token"]
build = int(time.time())
target = Path(f"/srv/vulnscan/workspaces/demo-{build}-{scenario}")
target.mkdir(parents=True)
if scenario == "vulnerable":
    (target / "app.py").write_text('import subprocess\n\ndef run(user_input):\n    return subprocess.run(user_input, shell=True)\n')
    (target / "requirements.txt").write_text("requests==2.19.1\n")
    # Chaîne générée pour le test ; aucun compte ni accès associé.
    (target / "demo.env").write_text('GITHUB_TOKEN=ghp_' + secrets.token_hex(18) + '\n')
else:
    (target / "app.py").write_text('def greet(name):\n    return f"Hello {name}"\n')
    (target / "requirements.txt").write_text("requests==2.34.2\n")
payload = {"target_path": str(target), "jenkins_build_number": build}
counts = {}
for scanner in ("trivy", "semgrep", "gitleaks"):
    print(f"Scan {scanner}…", flush=True)
    status, findings = call("POST", f"/projects/{project['id']}/scan/{scanner}", payload)
    if status != 200:
        raise SystemExit(f"Échec technique {scanner} : HTTP {status}, {findings}")
    counts[scanner] = len(findings)
status, findings = call("POST", f"/projects/{project['id']}/score?build={build}")
assert status == 200, (status, findings)
# L'IA est réellement appelée si sa clé est configurée ; aucun verdict simulé.
analyses = []
for finding in findings[:2]:
    status, result = call("POST", f"/findings/{finding['id']}/analyze")
    analyses.append({"finding": finding["id"], "http_status": status})
    if status != 200:
        print(f"Analyse IA indisponible (HTTP {status}).", flush=True)
        break
status, gate = call("GET", f"/projects/{project['id']}/quality-gate?build={build}&record=true")
report = {"scenario": scenario, "project_id": project["id"], "build": build, "scanners": counts, "analyses": analyses, "gate_http": status, "gate": gate}
Path(f"/srv/vulnscan/demo-{scenario}.json").write_text(json.dumps(report, indent=2, ensure_ascii=False))
print(json.dumps(report, indent=2, ensure_ascii=False))
if status not in (200, 422):
    raise SystemExit("Erreur technique du Quality Gate")
raise SystemExit(0 if status == 200 else 1)
