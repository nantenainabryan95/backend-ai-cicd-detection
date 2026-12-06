#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
base=/srv/vulnscan
release=${1:?Usage: apply.sh RELEASE_ID}
[[ "$release" =~ ^[a-zA-Z0-9_-]{7,64}$ ]] || exit 2
dir="$base/releases/$release"
test -f "$dir/docker-compose.prod.yml"
exec 9>"$base/deploy.lock"
flock -w 1200 9
compose() {
  RELEASE_ID="$release" docker compose --env-file "$base/.env.prod" -f "$dir/docker-compose.prod.yml" "$@"
}
previous=$(readlink -f "$base/current" || true)
compose config --quiet
# Build avant l'interruption du service en cours.
if ! docker image inspect "vulnscan-api:$release" "vulnscan-web:$release" >/dev/null 2>&1; then
  compose build --pull
fi
if [[ -n "$previous" && -f "$previous/docker-compose.prod.yml" ]]; then
  /usr/local/sbin/vulnscan-backup
fi
rollback() {
  status=$?
  trap - ERR
  if [[ -n "$previous" && -f "$previous/docker-compose.prod.yml" ]]; then
    echo "Déploiement échoué, retour aux images précédentes."
    RELEASE_ID="$(basename "$previous")" docker compose --env-file "$base/.env.prod" -f "$previous/docker-compose.prod.yml" up -d --no-build --wait --wait-timeout 180
  fi
  exit "$status"
}
trap rollback ERR
compose up -d --no-build --wait --wait-timeout 240
curl --fail --silent --show-error --max-time 15 http://127.0.0.1:8088/api/health
ln -sfn "$dir" "$base/current.new"
mv -Tf "$base/current.new" "$base/current"
printf '%s %s\n' "$(date -u +%FT%TZ)" "$release" >> "$base/deployments.log"
trap - ERR
echo "Release active : $release"
