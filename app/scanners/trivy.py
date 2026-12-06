# -----------------------------------------------------------------------------
# Ce fichier fait deux choses :
#  1) run_trivy_scan(...)   -> lance Trivy (via Docker) sur un dossier de code,
#                              récupère son résultat brut au format JSON.
#  2) parse_trivy_results(...) -> transforme ce JSON brut en une liste de
#                              dictionnaires Python, au format attendu par
#                              notre table "vulnerabilites".
# -----------------------------------------------------------------------------

import json
import subprocess

# -----------------------------------------------------------------------------
# Sources de la base de vulnérabilités de Trivy : (base principale, base Java).
#
# Trivy sait essayer plusieurs sources dans l'ordre (plusieurs options
# --db-repository). ATTENTION : indiquer une seule source REMPLACE la liste
# par défaut de Trivy (miroir Google puis GitHub) et supprime donc son repli
# automatique. On liste donc ici toutes les sources officielles.
#
# Les étiquettes (:2 pour la base, :1 pour la base Java) sont les versions de
# format actuelles ; Trivy les ajouterait de lui-même si on les omettait.
# -----------------------------------------------------------------------------
DB_REPOSITORIES = [
    ("mirror.gcr.io/aquasec/trivy-db:2",
     "mirror.gcr.io/aquasec/trivy-java-db:1"),
    ("ghcr.io/aquasecurity/trivy-db:2",
     "ghcr.io/aquasecurity/trivy-java-db:1"),
    ("public.ecr.aws/aquasecurity/trivy-db:2",
     "public.ecr.aws/aquasecurity/trivy-java-db:1"),
]

# -----------------------------------------------------------------------------
#   False (par défaut) : Trivy vérifie et télécharge une base plus récente si
#                        besoin (au plus une fois par jour) ; si tout échoue,
#                        la base déjà présente dans le volume "trivy-cache"
#                        sert de dernier recours.
#   True               : utilise UNIQUEMENT la base déjà en cache.
# -----------------------------------------------------------------------------
SKIP_DB_UPDATE = False

# Fragments (en minuscules) qui indiquent un problème de base de données ou de
# réseau, et non une erreur de scan : seuls ces cas justifient un nouvel essai.
_DB_ERROR_MARKERS = (
    "failed to download",
    "vulnerability db",
    "db error",
    "trivy-db",
    "trivy-java-db",
    "unexpected eof",
    "connection reset",
    "toomanyrequests",
    "unauthorized",
    "no such host",
    "dial tcp",
    "i/o timeout",
)


def _build_command(target_path, repositories, skip_update):
    """Construit la commande Docker qui lance Trivy."""
    command = [
        "docker", "run", "--rm",
        "-v", f"{target_path}:/target",
        "-v", "trivy-cache:/root/.cache/trivy",
        "aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36",
        "fs",
        "--format", "json",
        "--quiet",
        "--scanners", "vuln",
        "--timeout", "9m",
        "--skip-dirs", "venv",
        "--skip-dirs", "node_modules",
        "--skip-dirs", "frontend",
        "--skip-dirs", "__pycache__",
        "--skip-dirs", ".git",
    ]

    if skip_update:
        # Base du cache uniquement : aucune source à indiquer.
        command += ["--skip-db-update", "--skip-java-db-update"]
    else:
        for db_repo, java_db_repo in repositories:
            command += ["--db-repository", db_repo,
                        "--java-db-repository", java_db_repo]

    command.append("/target")  # doit rester le DERNIER argument
    return command


def _is_db_error(stderr: str) -> bool:
    message = (stderr or "").lower()
    return any(marker in message for marker in _DB_ERROR_MARKERS)


def run_trivy_scan(target_path: str) -> dict:
    """
    Lance Trivy sur "target_path", via Docker.

    Essais, dans l'ordre :
      1. les trois sources (miroir Google, GitHub, AWS) ;
      2. les mêmes sources, mais en commençant par AWS (une autre source
         passe en premier si la première a coupé la connexion) ;
      3. la base déjà présente dans le cache.

    Le scan n'échoue que si aucune base n'est disponible, ou si l'erreur n'a
    rien à voir avec la base.
    """
    rotated = DB_REPOSITORIES[2:] + DB_REPOSITORIES[:2]

    if SKIP_DB_UPDATE:
        attempts = [(DB_REPOSITORIES, True)]
    else:
        attempts = [(DB_REPOSITORIES, False), (rotated, False), (DB_REPOSITORIES, True)]

    errors: list[str] = []

    for repositories, skip_update in attempts:
        result = subprocess.run(
            _build_command(target_path, repositories, skip_update),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",   # un caractère illisible devient "?" au lieu de planter
            timeout=600,
        )

        if result.returncode == 0:
            if not result.stdout:
                raise RuntimeError(
                    "Trivy n'a rien renvoyé sur sa sortie standard. "
                    f"Détail : {result.stderr}"
                )
            try:
                return json.loads(result.stdout)
            except json.JSONDecodeError as exc:
                raise RuntimeError(
                    "Trivy a terminé correctement mais son résultat "
                    "n'est pas un JSON valide."
                ) from exc

        # Erreur sans rapport avec la base : inutile de réessayer.
        if not _is_db_error(result.stderr):
            raise RuntimeError(f"Trivy a échoué : {result.stderr}")

        source = "base en cache" if skip_update else repositories[0][0]
        errors.append(f"[{source}] {(result.stderr or '').strip()[-300:]}")
        print(f"[Trivy] Base de vulnérabilités indisponible ({source}), essai suivant.")

    raise RuntimeError(
        "Trivy n'a pas pu obtenir sa base de vulnérabilités "
        "(réseau instable ou base absente du cache). Tentatives : "
        + " | ".join(errors)
    )


# -----------------------------------------------------------------------------
# Correspondance entre les niveaux Trivy et les valeurs de notre base.
# -----------------------------------------------------------------------------

_SEVERITY_MAP = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "UNKNOWN": "low",
}


def parse_trivy_results(raw_results: dict) -> list[dict]:
    """
    Transforme le JSON brut de Trivy en une liste de dictionnaires.

    Chaque dictionnaire correspond à une vulnérabilité et contient les
    informations nécessaires pour créer un objet Finding en base de données.

    Exemple de structure Trivy :

    {
        "Results": [
            {
                "Target": "requirements.txt",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-12345",
                        "PkgName": "example",
                        "Severity": "HIGH",
                        ...
                    }
                ]
            }
        ]
    }
    """

    findings: list[dict] = []

    # Parcours des résultats retournés par Trivy.
    for result in raw_results.get("Results", []):

        # Fichier ou cible analysée.
        file_path = result.get("Target", "")

        # Parcours des vulnérabilités trouvées dans cette cible.
        # ("or []" : Trivy peut renvoyer null quand il n'y a rien.)
        for vuln in result.get("Vulnerabilities") or []:

            # Niveau de sévérité brut fourni par Trivy.
            severity_raw = vuln.get("Severity", "UNKNOWN")

            # -----------------------------------------------------------------
            # Récupération du score CVSS.
            # -----------------------------------------------------------------

            cvss_score = None

            cvss_data = vuln.get("CVSS", {})

            # Les données CVSS peuvent provenir de différentes sources.
            for source in ("nvd", "redhat", "ghsa"):

                source_data = cvss_data.get(source, {})

                score = source_data.get("V3Score")

                if score is not None:
                    cvss_score = score
                    break

            # -----------------------------------------------------------------
            # Construction du finding.
            # -----------------------------------------------------------------

            findings.append(
                {
                    "title": (
                        f"{vuln.get('VulnerabilityID')} "
                        f"— {vuln.get('PkgName')}"
                    ),

                    "description": (
                        vuln.get("Description", "")[:2000]
                    ),

                    "scanner_name": "trivy",

                    "vulnerability_id": (
                        vuln.get("VulnerabilityID")
                    ),

                    "file_path": file_path,

                    "raw_severity": severity_raw,

                    "cvss_score": cvss_score,

                    "fix_available": bool(
                        vuln.get("FixedVersion")
                    ),

                    "severity": _SEVERITY_MAP.get(
                        severity_raw,
                        "low",
                    ),
                }
            )

    return findings
