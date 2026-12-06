#!/usr/bin/env bash
# Exécuter en root depuis une release vérifiée. Ne modifie pas les autres sites.
set -Eeuo pipefail
umask 077
base=/srv/vulnscan
source_dir=$(cd "$(dirname "$0")/.." && pwd)
install -d -m 700 "$base" "$base/releases" "$base/backups"
install -d -m 755 "$base/workspaces" /var/www/vulnscan-acme
if [[ ! -f "$base/.env.prod" ]]; then
  python3 - <<'PY'
from pathlib import Path
import secrets
p = Path('/srv/vulnscan/.env.prod')
p.write_text(f'POSTGRES_PASSWORD={secrets.token_hex(32)}\nJWT_SECRET={secrets.token_hex(48)}\n'
             'LLM_PROVIDER=groq\nLLM_API_KEY=\nLLM_MODEL=openai/gpt-oss-120b\n'
             'CORS_ORIGINS=https://vulnscan.4unit-vision.mg\nSCAN_ROOT=/srv/vulnscan/workspaces\nWEB_PORT=8088\n')
p.chmod(0o600)
PY
fi
for name in apply receive backup; do
  install -m 750 -o root -g root "$source_dir/deploy/$name.sh" "/usr/local/sbin/vulnscan-$name"
done
install -d -m 750 /usr/local/lib/vulnscan
install -m 640 -o root -g root "$source_dir/deploy/pipeline.py" /usr/local/lib/vulnscan/pipeline.py
if [[ ! -d "$base/repository.git" ]]; then
  git clone --bare https://github.com/nantenainabryan95/backend-ai-cicd-detection.git "$base/repository.git"
fi
printf '%s\n' '17 2 * * * root /usr/local/sbin/vulnscan-backup >> /var/log/vulnscan-backup.log 2>&1' > /etc/cron.d/vulnscan-backup
chmod 644 /etc/cron.d/vulnscan-backup
echo 'Provisionnement terminé ; clé Groq à renseigner séparément.'
