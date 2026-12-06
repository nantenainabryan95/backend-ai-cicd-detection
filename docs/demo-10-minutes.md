# Démonstration de 10 minutes

Fil conducteur : « Une livraison n'est autorisée qu'après analyse des risques ; l'IA conseille, un humain décide. »

Préparer deux onglets : le site HTTPS connecté en `luckynfinite` ou `nantenainabryan95`, et GitHub Actions. Préparer aussi un terminal `ssh vulscan`. Ne jamais projeter les fichiers d'accès, les secrets ou leurs commandes d'affichage. Les fichiers de démonstration sont seulement scannés, jamais exécutés.

| Temps | Action | Preuve à montrer |
|---|---|---|
| 0:00–1:00 | Présenter le problème et le trajet commit → tests → scanners → IA → décision → gate → déploiement. | URL HTTPS et architecture. |
| 1:00–2:00 | Ouvrir le projet « Démo CI/CD — code inerte ». | Scans et builds déjà préparés pour garantir le rythme. |
| 2:00–4:00 | Montrer une dépendance ancienne, `subprocess(..., shell=True)` et un faux jeton généré pour le test. | Résultats distincts de Trivy, Semgrep et Gitleaks, sévérité et priorité. |
| 4:00–6:00 | Ouvrir une analyse IA réelle et son correctif proposé. | Modèle, raisonnement et validation humaine en attente. Expliquer qu'aucun statut n'est modifié automatiquement par l'IA. |
| 6:00–7:00 | Afficher le build vulnérable bloqué avec les seuils à zéro. | Gate HTTP 422 et findings bloquants, historique dans l'application. |
| 7:00–8:30 | Présenter la version corrigée et son build propre. | Zéro finding, gate HTTP 200. Ne pas supprimer les anciennes preuves. |
| 8:30–9:30 | Montrer le workflow GitHub de cette livraison. | Tests, audits, build, scanners applicatifs et étape déploiement. Le montrer comme exécuté seulement après un vrai run terminé. |
| 9:30–10:00 | Conclure sur la traçabilité et la reprise. | Santé HTTPS, release active, sauvegarde et retour arrière vérifiés. |

## Préparation et commandes

```bash
ssh vulscan
sudo python3 /srv/vulnscan/current/deploy/demo.py vulnerable
# Sortie 1 attendue : le gate doit bloquer.
sudo python3 /srv/vulnscan/current/deploy/demo.py fixed
# Sortie 0 attendue : le gate doit autoriser.
```

L'échantillon vulnérable contient `requests==2.19.1`, une fonction avec `shell=True` et un faux jeton sans accès associé. L'échantillon corrigé contient une fonction simple et une version actuelle de Requests. Les rapports sont conservés dans `/srv/vulnscan/demo-vulnerable.json` et `demo-fixed.json`. Les numéros de build séparent les findings du scénario courant des anciens.

Effectuer les scans avant la présentation : un téléchargement initial de la base Trivy ou une attente Groq peut prendre plusieurs minutes. Pendant les dix minutes, lancer éventuellement un nouveau run, mais montrer aussi les résultats préparés et annoncer leur origine. Ne pas simuler un verdict IA si le fournisseur est indisponible.

L'approbation d'une IA « vraie menace » garde le finding bloquant. Pour montrer un faux positif accepté, choisir un cas de test dont cette qualification est justifiée et saisir la justification humaine ; ne pas reclasser une vraie vulnérabilité uniquement pour rendre le pipeline vert.

## Collaboration

Le compte `nantenainabryan95` possède le rôle applicatif `tech_lead`, adapté aux décisions et seuils, sans gestion des utilisateurs. La revue du code passe par une PR vers `master`. Aucun message ni identifiant n'est envoyé automatiquement au collaborateur.
