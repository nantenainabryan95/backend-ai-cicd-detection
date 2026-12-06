#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
base=/srv/vulnscan
dir=$(readlink -f "$base/current")
install -d -m 700 "$base/backups"
file="$base/backups/$(date -u +%Y%m%dT%H%M%S)-vulnscan.sql.gz"
RELEASE_ID="$(basename "$dir")" docker compose --env-file "$base/.env.prod" -f "$dir/docker-compose.prod.yml" exec -T postgres pg_dump -U vulnscan -d vulnscan | gzip > "$file.tmp"
gzip -t "$file.tmp"
mv "$file.tmp" "$file"
# Supprime uniquement les sauvegardes créées par ce script après 14 jours.
find "$base/backups" -maxdepth 1 -type f -name '*-vulnscan.sql.gz' -mtime +14 -delete
echo "Sauvegarde : $file"
