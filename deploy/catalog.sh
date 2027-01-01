#!/bin/bash
# Run on the server as root, after building: the CurseForge catalog at
# catalog.xero.lol. It can be run again to update. Needs the certificate that
# domain.sh gets and the fogat-catalog user from install.sh.
# The CurseForge API key is not made here: it is supplied by the owner from a
# CurseForge account (https://console.curseforge.com, API Keys). It is asked
# without being shown and stays in /etc/fogat/curseforge.key.
set -euo pipefail
HOST=catalog.xero.lol; CERT=/etc/letsencrypt/live/fogat-xero.lol
KEY=/etc/fogat/curseforge.key; CONFIG=/etc/fogat/catalog.json
if [ ! -s "$KEY" ]; then
  read -rsp "CurseForge API key (from your CurseForge account, not shown): " CFKEY; echo
  [ -n "$CFKEY" ] || { echo "No key was given."; exit 1; }
  (umask 077; printf '%s\n' "$CFKEY" > "$KEY.new")
  unset CFKEY
  chown root:fogat-catalog "$KEY.new"; chmod 640 "$KEY.new"; mv "$KEY.new" "$KEY"
fi
chown root:fogat-catalog "$KEY"; chmod 640 "$KEY"
printf '{ "listen": "127.0.0.1:7482", "key_file": "%s", "api": "https://api.curseforge.com" }\n' "$KEY" > "$CONFIG"
chmod 644 "$CONFIG"
BIN=/opt/fogat/src/fogat-edge/target/release/fogat-catalog
if [ -x "$BIN" ]; then
  install -m 755 "$BIN" /opt/fogat/bin/
else
  echo "fogat-catalog is not built ($BIN). Build it with: cargo build --release -p fogat-catalog"
  exit 1
fi
install -m 644 /opt/fogat/src/fogat-edge/deploy/fogat-catalog.service /etc/systemd/system/
systemctl daemon-reload; systemctl enable -q fogat-catalog; systemctl restart fogat-catalog
SITE=/etc/nginx/sites-available/$HOST.conf
cat > "$SITE" <<N
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name $HOST;
    ssl_certificate $CERT/fullchain.pem;
    ssl_certificate_key $CERT/privkey.pem;
    access_log off;
    client_max_body_size 64k;
    server_tokens off;
    location / {
        proxy_pass http://127.0.0.1:7482;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header Host \$host;
        proxy_read_timeout 60s;
        proxy_send_timeout 60s;
    }
    # What Fogat itself downloads: each version has its folder and never changes
    location ^~ /files/ {
        alias /opt/fogat/files/;
        default_type text/plain;
        add_header Cache-Control "public, max-age=31536000, immutable";
        add_header X-Content-Type-Options nosniff;
    }
    # Files are streamed for as long as a large modpack takes
    location /v1/curseforge/download/ {
        proxy_pass http://127.0.0.1:7482;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header Host \$host;
        proxy_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
N
install -d -m 755 /opt/fogat/files
ln -sf "$SITE" /etc/nginx/sites-enabled/
if ! nginx -t -q; then rm -f "/etc/nginx/sites-enabled/$HOST.conf"; echo "nginx does not accept it; it was taken out."; exit 1; fi
systemctl reload nginx
sleep 1; systemctl is-active fogat-catalog
curl -fsS -m 10 --resolve "$HOST:443:127.0.0.1" "https://$HOST/" | grep -qx Fogat || { echo "Smoke test failed: / did not answer."; exit 1; }
CODE=$(curl -sS -m 10 -o /dev/null -w '%{http_code}' --resolve "$HOST:443:127.0.0.1" -X POST \
  -H 'content-type: application/json' -d '{"ids":[1]}' "https://$HOST/v1/curseforge/mods" || true)
if [ "$CODE" != 401 ]; then
  echo "Smoke test failed: an unsigned request got $CODE instead of 401."; exit 1
fi
echo "Ready."
