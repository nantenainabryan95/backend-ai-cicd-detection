# -----------------------------------------------------------------------------
# KEV (Known Exploited Vulnerabilities) est un catalogue public tenu par la
# CISA (l'agence de cybersécurité américaine) : il liste les CVE dont on SAIT,
# avec certitude, qu'ils sont activement exploités dans de vraies attaques.
# Être dans cette liste doit faire monter la priorité en flèche, quel que
# soit le CVSS.
# -----------------------------------------------------------------------------

import time

import requests

KEV_CATALOG_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

# Après un échec de téléchargement, on attend ce délai (en secondes) avant de
# réessayer. Sans cette pause, chaque CVE d'un même scan relancerait un
# téléchargement voué à l'échec, avec 15 secondes d'attente à chaque fois.
RETRY_DELAY_SECONDS = 300

# Le catalogue est gardé en mémoire UNIQUEMENT s'il a été téléchargé avec
# succès, pour ne pas le re-télécharger à chaque vulnérabilité (le fichier fait
# plusieurs Mo). "None" veut dire "pas encore chargé".
_kev_cache: set[str] | None = None

# Moment (horloge monotone) du dernier échec de téléchargement, ou None.
_last_failure: float | None = None


def _load_kev_catalog() -> set[str] | None:
    """
    Renvoie l'ensemble des identifiants CVE du catalogue KEV, ou None si le
    catalogue est indisponible pour l'instant.

    Un "set" permet de vérifier très rapidement si un CVE y figure, sans
    parcourir toute la liste à chaque fois.

    Un échec n'est PAS mémorisé comme un catalogue vide : le prochain appel,
    une fois le délai de pause écoulé, retentera le téléchargement. Il n'est
    donc pas nécessaire de redémarrer l'API après une panne.
    """
    global _kev_cache, _last_failure  # nécessaire pour MODIFIER ces variables

    if _kev_cache is not None:
        return _kev_cache

    # Échec récent : on ne retente pas tout de suite.
    if (
        _last_failure is not None
        and time.monotonic() - _last_failure < RETRY_DELAY_SECONDS
    ):
        return None

    try:
        response = requests.get(KEV_CATALOG_URL, timeout=15)
        response.raise_for_status()
        data = response.json()

        # Le catalogue a la forme { "vulnerabilities": [ {"cveID": "CVE-..."}, ... ] }
        _kev_cache = {item["cveID"] for item in data.get("vulnerabilities", [])}
        _last_failure = None

    except (requests.RequestException, KeyError, ValueError) as e:
        print(
            f"[KEV] Impossible de télécharger le catalogue : {e}. "
            f"Nouvelle tentative dans {RETRY_DELAY_SECONDS // 60} minutes au plus tôt."
        )
        _last_failure = time.monotonic()
        return None

    return _kev_cache


def is_in_kev(cve_id: str) -> bool:
    """
    Renvoie True si ce CVE est activement exploité, selon la CISA.

    Si le catalogue est indisponible, renvoie False : le calcul du score
    continue sans ce facteur.
    """
    if not cve_id:
        return False

    catalog = _load_kev_catalog()
    if catalog is None:
        return False

    return cve_id in catalog