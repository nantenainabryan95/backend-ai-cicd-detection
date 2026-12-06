# Preuves de validation — 6 décembre 2026

Ces observations proviennent des commandes et scénarios exécutés pendant la préparation de la livraison. L'exécution GitHub Actions doit être vérifiée séparément sur la PR, puis sur `master` après fusion.

| Critère | Résultat observé |
|---|---|
| Backend Python 3.12 | 79 tests réussis ; avertissements de dépréciation TestClient et crypt. |
| Dépendances Python | `pip-audit -r requirements.txt` : aucune vulnérabilité connue après correctifs. |
| Frontend | `npm run lint` sans erreur, cinq avertissements préexistants ; build réussi. Une régression révélée par le navigateur (dernier build sans finding ignoré) est couverte par quatre tests ciblés. |
| Dépendances npm | Audit sans vulnérabilité connue après mise à jour du lockfile. |
| HTTPS | Accueil et `/api/health` répondent 200 avec certificat Let's Encrypt. |
| Authentification et rôles | Connexions admin, tech_lead et developer ; accès anonyme refusé ; création d'utilisateur refusée aux deux rôles non administrateurs. |
| Restriction des scans | Une cible `/etc` est refusée ; tests de symlinks et de panne de scanners réussis. |
| Scénario vulnérable | Build `1796551426` : Trivy 5 findings, Semgrep 1, Gitleaks 1 ; deux analyses Groq réelles HTTP 200 ; gate HTTP 422 avec trois findings élevés bloquants. |
| Scénario corrigé | Build `1796551480` : zéro finding pour chacun des trois scanners ; gate HTTP 200. |
| Sauvegarde et restauration | Dump restauré dans une base temporaire, sept findings identiques ; base temporaire supprimée après vérification. |
| Retour arrière | Release de contrôle avec healthcheck volontairement invalide rejetée ; reprise automatique de `candidate-20261206`, santé rétablie et lien `current` conservé. |
| Clé CI | Commande arbitraire refusée ; SHA absent de la tête `master` refusé. |
| Coexistence | Ticketplus et VulnScan répondent tous deux HTTP 200 après les opérations. |

Les fixtures sont inertes ; aucune vulnérabilité de démonstration n'est exposée comme endpoint exécutable. Les anciens rapports et builds sont conservés. Les sauvegardes hors serveur, les protections GitHub et les réglages du tableau de bord Cloudflare restent hors des garanties vérifiées.
