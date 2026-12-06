"""Barrière métier avant déploiement : scanners réels, score et Quality Gate.

Installé root:root sous /usr/local/lib/vulnscan par provision.sh.
La cible est une archive du SHA Git testé, sans secrets de production.
"""
import json
from pathlib import Path
import sys
import urllib.error
import urllib.parse
import urllib.request

sha, build = sys.argv[1:]
assert len(sha) == 40 and all(c in "0123456789abcdef" for c in sha)
assert build.isdigit()
base = "http://127.0.0.1:8088/api"
token = None


def call(method, route, payload=None, form=False):
    headers = {"Authorization": "Bearer " + token} if token else {}
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
        data = (urllib.parse.urlencode(payload) if form else json.dumps(payload)).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(base + route, data=data, headers=headers, method=method), timeout=1200) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, json.load(error)


def require(method, route, payload=None, form=False):
    status, data = call(method, route, payload, form)
    if status != 200:
        raise SystemExit(f"API {route}: HTTP {status} — {data}")
    return data


credentials = json.loads(Path("/srv/vulnscan/access.json").read_text())
token = require("POST", "/auth/login", {"username": "luckynfinite", "password": credentials["luckynfinite"]}, True)["access_token"]
project_name = "backend-ai-cicd-detection — CI"
projects = require("GET", "/projects")
project = next((p for p in projects if p["name"] == project_name), None)
if project is None:
    project = require("POST", "/projects", {"name": project_name, "repository_url": "https://github.com/nantenainabryan95/backend-ai-cicd-detection"})
    require("PUT", f"/projects/{project['id']}/quality-gate/settings", {"max_critical": 0, "max_high": 0})
project_id = project["id"]
token = require("POST", "/auth/login", {"username": "jenkins", "password": credentials["jenkins"]}, True)["access_token"]
payload = {"target_path": f"/srv/vulnscan/workspaces/ci-{sha}", "jenkins_build_number": int(build), "git_commit_sha": sha}
for scanner in ("trivy", "semgrep", "gitleaks"):
    print(f"Scan {scanner} du commit {sha}…", flush=True)
    findings = require("POST", f"/projects/{project_id}/scan/{scanner}", payload)
    print(f"{scanner}: {len(findings)} finding(s)", flush=True)
findings = require("POST", f"/projects/{project_id}/score?build={build}")
for finding in findings[:2]:
    if not require("GET", f"/findings/{finding['id']}/analyses"):
        status, _ = call("POST", f"/findings/{finding['id']}/analyze")
        print(f"Analyse IA #{finding['id']}: HTTP {status}", flush=True)
        if status != 200:
            # L'IA conseille ; elle ne contourne pas le gate déterministe.
            print("IA indisponible ; les findings restent soumis au Quality Gate.", flush=True)
            break
status, gate = call("GET", f"/projects/{project_id}/quality-gate?build={build}&record=true")
print(json.dumps({"commit": sha, "build": int(build), "gate": gate}, ensure_ascii=False), flush=True)
if status != 200:
    raise SystemExit("Déploiement bloqué par le Quality Gate" if status == 422 else f"Erreur technique du gate : HTTP {status}")
