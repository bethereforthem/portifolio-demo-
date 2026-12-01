#!/bin/bash
# =============================================================================
# update-site: pull the latest code from GitHub and put it live.
#
# Install once (WSL Ubuntu-20.04):
#   sudo install -m 755 deploy/update-site.sh /usr/local/bin/update-site
# Then, after every `git push`, on the server just run:  update-site
#
# What it does, and why:
#   1. git pull                        latest code from GitHub
#   2. rsync to /var/www/portfolio     WITHOUT deleting .env, node_modules or data/
#                                      (the old `rsync --delete` wiped the secrets and
#                                      packages, so a restart came up with security OFF)
#   3. restore .env from /etc/portfolio/portfolio.env if it is missing
#   4. npm ci when package-lock.json changed or node_modules is missing
#   5. restart the Node server         (without this the old code keeps running in
#                                      memory and changes only *look* deployed)
#   6. health check, and a warning if ngrok runs without the traffic policy
#      (then no country header reaches the site and country rules cannot work)
# =============================================================================
set -euo pipefail

REPO=/home/kayigire/portifolio-demo-
SITE=/var/www/portfolio
ENV_BACKUP=/etc/portfolio/portfolio.env
HOST_HEADER="Host: egomaniac-viewless-brick.ngrok-free.dev"

echo "==> 1. git pull"
cd "$REPO"
if [ "$(id -u)" = 0 ]; then
  sudo -u "$(stat -c %U "$REPO")" git pull --ff-only # run as the repo's owner (git refuses root here)
else
  git pull --ff-only
fi

echo "==> 2. copy code to $SITE (keeping .env, node_modules, data)"
sudo rsync -a --delete \
  --exclude='.git' --exclude='.env' --exclude='node_modules' --exclude='data' --exclude='.data' \
  "$REPO"/ "$SITE"/

echo "==> 3. check .env"
if [ ! -s "$SITE/.env" ]; then
  if sudo test -s "$ENV_BACKUP"; then
    sudo cp "$ENV_BACKUP" "$SITE/.env"
    echo "    restored .env from $ENV_BACKUP"
  else
    echo "ERROR: $SITE/.env is missing and there is no backup at $ENV_BACKUP." >&2
    echo "       The site was NOT restarted (it would start with access control off)." >&2
    exit 1
  fi
fi
sudo mkdir -p "$(dirname "$ENV_BACKUP")"
sudo cp "$SITE/.env" "$ENV_BACKUP"
sudo chmod 600 "$ENV_BACKUP"
sudo chown -R www-data:www-data "$SITE"
sudo chmod 600 "$SITE/.env"

echo "==> 4. packages"
LOCK_HASH=$(sha256sum "$SITE/package-lock.json" | cut -d' ' -f1)
if [ ! -d "$SITE/node_modules" ] || [ "$(sudo cat "$SITE/node_modules/.deployed-lock" 2>/dev/null)" != "$LOCK_HASH" ]; then
  (cd "$SITE" && sudo -u www-data HOME=/tmp npm ci --omit=dev --no-audit --no-fund)
  echo "$LOCK_HASH" | sudo -u www-data tee "$SITE/node_modules/.deployed-lock" > /dev/null
else
  echo "    unchanged"
fi

echo "==> 5. restart the Node server"
sudo systemctl restart portfolio

echo "==> 6. health check"
ok=""
for _ in $(seq 1 30); do
  code=$(curl -s -o /dev/null -w '%{http_code}' -H "$HOST_HEADER" -H 'X-Forwarded-Proto: https' http://127.0.0.1:5000/index.html || true)
  if [ "$code" = "200" ]; then ok=1; break; fi
  sleep 1
done
if [ -z "$ok" ]; then
  echo "ERROR: the site did not answer after the restart. Last log lines:" >&2
  sudo journalctl -u portfolio -n 20 --no-pager >&2
  exit 1
fi
sudo journalctl -u portfolio -n 3 --no-pager | grep -iE 'warn|missing|error' && echo "    ^ check the warnings above" || true

if pgrep -fx 'ngrok http 80' > /dev/null || pgrep -f 'ngrok http( --url[= ][^ ]+)? 80$' > /dev/null; then
  echo "NOTE: ngrok was started by hand (without the traffic policy). Country and IP rules still work"
  echo "      (the site uses its GeoIP database and checks IPs itself), but the extra IP blocking at the"
  echo "      ngrok edge is off. To turn it on: stop that ngrok (Ctrl+C) and run sudo systemctl restart ngrok-portfolio"
elif ! systemctl is-active --quiet ngrok-portfolio; then
  echo "WARNING: ngrok-portfolio is not running: sudo systemctl restart ngrok-portfolio"
fi

if [ ! -s /var/lib/portfolio-geoip/country.mmdb ]; then
  echo "WARNING: no GeoIP database: run  sudo -u www-data HOME=/tmp node $SITE/scripts/update-geoip.mjs /var/lib/portfolio-geoip/country.mmdb"
fi

echo "Site updated and restarted at $(date)"
