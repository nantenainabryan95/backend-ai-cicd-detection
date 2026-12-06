#!/usr/bin/env bash
# Installé root:root dans /usr/local/sbin/vulnscan-receive.
# La clé CI ne peut que déployer la tête de master du dépôt fixé ci-dessous.
set -Eeuo pipefail
umask 077
command=${1:-}
[[ "$command" =~ ^deploy\ ([0-9a-f]{40})\ ([0-9]{1,10})$ ]] || { echo 'Commande refusée'; exit 2; }
sha=${BASH_REMATCH[1]}
build=${BASH_REMATCH[2]}
base=/srv/vulnscan
exec 8>"$base/receive.lock"
flock -w 1200 8
git -C "$base/repository.git" fetch --quiet origin master
[[ "$(git -C "$base/repository.git" rev-parse FETCH_HEAD)" == "$sha" ]] || {
  echo 'Seule la tête actuelle de master peut être déployée'; exit 3;
}
dir="$base/releases/$sha"
if [[ ! -d "$dir" ]]; then
  install -d -m 700 "$dir"
  git -C "$base/repository.git" archive "$sha" | tar -x -C "$dir"
fi
workspace="$base/workspaces/ci-$sha"
if [[ ! -d "$workspace" ]]; then
  install -d -m 755 "$workspace"
  git -C "$base/repository.git" archive "$sha" | tar -x -C "$workspace"
fi
python3 /usr/local/lib/vulnscan/pipeline.py "$sha" "$build"
/usr/local/sbin/vulnscan-apply "$sha"
