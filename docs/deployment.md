# Déploiement VulnScan

## Environnement

- URL : https://vulnscan.4unit-vision.mg
- Serveur : `66.42.93.58`, connexion opérateur `ssh vulscan`.
- Application sur la branche `master` ; `main` ne contient que le README initial.
- Projet Compose fixe : `vulnscan-prod`. PostgreSQL n'a aucun port public ; API sur `127.0.0.1:8000`, interface sur `127.0.0.1:8088` derrière le Nginx existant.
- Les autres applications du serveur ne doivent pas être modifiées.

## Fichiers privés et comptes

`/srv/vulnscan/.env.prod` contient les secrets PostgreSQL, JWT et Groq (mode 600, root). Aucun secret n'est présent dans Git. Le modèle de production est `openai/gpt-oss-120b`, à vérifier dans la liste des modèles Groq si sa disponibilité change.

`/srv/vulnscan/access.json` contient les mots de passe initiaux aléatoires : `luckynfinite` (admin), `nantenainabryan95` (tech_lead), `jenkins` (developer, compte de service). L'opérateur peut les consulter avec `ssh vulscan`, puis `sudo cat /srv/vulnscan/access.json`. Transmettre les accès individuels par un canal privé. Le provisionnement ne contacte pas le collaborateur.

Après un changement de mot de passe du compte de service, actualiser ce fichier privé : les scripts serveur l'utilisent pour se connecter à l'API. Le script `create_accounts.py` n'est destiné qu'au premier démarrage ; ne pas écraser `access.json` lors d'une nouvelle exécution.

## Premier démarrage

Installer Docker et Compose depuis une source prise en charge par le système. Créer une release vérifiée sous `/srv/vulnscan/releases/<identifiant>`. Depuis cette release, exécuter `sudo bash deploy/provision.sh`, renseigner la clé Groq dans le fichier privé, puis `sudo /usr/local/sbin/vulnscan-apply <identifiant>`.

Le bootstrap doit précéder le premier pipeline : le Quality Gate s'appuie sur l'API déjà démarrée. Créer les comptes avec `deploy/create_accounts.py` dans le conteneur API et rediriger sa sortie vers le fichier privé `access.json` sous un `umask 077`.

Installer le vhost `deploy/nginx.conf` une seule fois, vérifier `nginx -t`, puis émettre le certificat avec Certbot. Certbot modifie le vhost pour HTTPS ; ne pas le remplacer lors des mises à jour. Renouvellement automatique géré par Certbot.

Le DNS existant résout directement l'adresse du serveur. Le tableau de bord Cloudflare et son mode TLS ne sont pas accessibles dans cette session. Si le proxy Cloudflare est activé, utiliser Full (strict), avec le certificat origine valide ; ne pas changer les réglages de toute la zone sans examiner les autres sites.

## CI/CD et collaboration

`.github/workflows/delivery.yml` valide les PR vers `master` et les pushes vers `master` ou `deploy/**` :  tests backend Python 3.12, audit Python, lint/build/audit npm sous Node 22, configuration et build des conteneurs.

Après un push sur `master` ayant passé ces contrôles, GitHub Actions utilise exclusivement :

- `VULNSCAN_DEPLOY_KEY` : clé dédiée, différente de la clé personnelle de l'opérateur.
- `VULNSCAN_KNOWN_HOSTS` : clés du serveur déjà vérifiées, sans acceptation automatique d'une nouvelle clé.

Le compte Unix `vulnscan-deploy` n'a pas de shell utilisable avec cette clé. Sa clé SSH force le récepteur root installé dans `/usr/local/sbin/vulnscan-receive`. Celui-ci refuse toute commande autre que `deploy <SHA40> <numéro-build>`, et refuse un SHA différent de la tête actuelle de `master` du dépôt fixé.

Le récepteur archive ce commit dans un workspace sans secrets. Les scanners réels Trivy, Semgrep et Gitleaks s'exécutent via l'API, suivis du scoring, de deux analyses IA au maximum et du Quality Gate. Le projet CI démarre avec zéro critique et zéro haute autorisées ; les modifications ultérieures des seuils relèvent de l'interface et des rôles autorisés. Une panne de scan ou un gate bloqué empêche le déploiement. Une IA indisponible ne supprime pas les findings et ne contourne pas le gate.

Le champ historique `jenkins_build_number` enregistre ici le numéro du run GitHub Actions ; le SHA réel est conservé. Le `Jenkinsfile` existant reste disponible pour les autres projets ; Jenkins n'est pas installé par cette livraison.

Le build serveur produit `vulnscan-api:<SHA>` et `vulnscan-web:<SHA>`. Les images d'une release déjà construite sont réutilisées. Ne pas réétiqueter ces images ni supprimer celles des releases conservées. Les scripts privilégiés ne se mettent pas à jour automatiquement depuis le dépôt : toute modification exige une revue puis un nouveau provisionnement opérateur.

Travailler par branches et PR vers `master`, en préservant les commits et l'auteur existants. La protection des branches et l'obligation de revue nécessitent les droits du propriétaire ; elles ne sont pas présentées comme activées.

## Exploitation

```bash
ssh vulscan
sudo cat /srv/vulnscan/deployments.log
sudo docker ps --filter name=vulnscan-prod
sudo docker logs --tail 100 vulnscan-prod-api-1
sudo /usr/local/sbin/vulnscan-backup
```

Pour une commande Compose manuelle, toujours indiquer la release ; sinon Compose cherchera les images `:local` :

```bash
sudo sh -c 'cd /srv/vulnscan/current; RELEASE_ID="$(basename "$(pwd -P)")" docker compose --env-file /srv/vulnscan/.env.prod -f docker-compose.prod.yml ps'
```

Les sauvegardes PostgreSQL sont compressées sous `/srv/vulnscan/backups`, quotidiennes à 02:17 UTC, avec rétention de 14 jours. Une sauvegarde précède les mises à jour. Ces copies sont sur le même serveur : une copie hors serveur reste à mettre en place avec une destination choisie par le propriétaire.

Le déploiement attend les healthchecks et vérifie `/api/health` avant de changer le lien `current`. En cas d'échec, il relance les images de la release précédente. Pour un retour arrière manuel, sélectionner une release connue puis lancer Compose avec son `RELEASE_ID`, `--no-build` et `--wait`, vérifier la santé puis rétablir le lien `current`. Ne pas reconstruire une ancienne release pour restaurer un ancien binaire.

Le schéma utilise actuellement `create_all`, sans migrations versionnées. Le retour aux images précédentes ne restaure pas la base. Toute future migration destructive exige une procédure de sauvegarde/restauration et une validation spécifique.

## Limites de sécurité

Les utilisateurs applicatifs sont des collaborateurs de confiance. L'API dispose du socket Docker hôte pour lancer les scanners : sa compromission donnerait des privilèges élevés sur ce serveur partagé. Les chemins sont limités au workspace prévu et les symlinks refusés, mais cela ne remplace pas une machine de scan isolée pour un service multitenant ouvert au public. L'inscription publique n'est pas activée. Ne pas donner de compte à des utilisateurs non fiables.

Les images scanners sont fixées par digest et doivent être actualisées volontairement. L'audit des dépendances applicatives n'est pas un audit complet du système ou de toutes les couches des images. Les avertissements React préexistants restent à traiter séparément.

Impact de livraison : patch (déploiement et corrections de sécurité), sans changement de version ni historique réécrit.
