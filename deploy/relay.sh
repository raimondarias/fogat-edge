#!/bin/bash
# Run on the server as root, after building: the relay and the phone app, at
# app.xero.lol. It can be run again to update. Needs the certificate that
# domain.sh gets. The phone app's files are expected in /opt/fogat/src/phone.
set -euo pipefail
HOST=app.xero.lol; CERT=/etc/letsencrypt/live/fogat-xero.lol
install -m 755 /opt/fogat/src/fogat-edge/target/release/fogat-relay /opt/fogat/bin/
echo "{ \"listen\": \"127.0.0.1:7490\", \"host\": \"$HOST\" }" > /etc/fogat/relay.json
install -m 644 /opt/fogat/src/fogat-edge/deploy/fogat-relay.service /etc/systemd/system/
systemctl daemon-reload; systemctl enable -q fogat-relay; systemctl restart fogat-relay
# The old numbered files stay a while: a phone may still be loading them
mkdir -p /opt/fogat/www
cp -r /opt/fogat/src/phone/. /opt/fogat/www/
chmod -R a+rX /opt/fogat/www
find /opt/fogat/www/assets -type f -mtime +30 -delete
SITE=/etc/nginx/sites-available/$HOST.conf
cat > "$SITE" <<N
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name $HOST;
    ssl_certificate $CERT/fullchain.pem;
    ssl_certificate_key $CERT/privkey.pem;
    access_log off;
    client_max_body_size 1k;
    server_tokens off;
    root /opt/fogat/www;
    types {
        text/html html; text/css css; text/javascript js; application/wasm wasm;
        application/manifest+json webmanifest; image/png png; image/x-icon ico; application/json json;
    }
    # Only its own code runs, and it only talks to this server
    add_header Content-Security-Policy "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https://cdn.modrinth.com https://soulshale.org; connect-src 'self' wss://$HOST; manifest-src 'self'; worker-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'" always;
    add_header Permissions-Policy "camera=(self), microphone=(), geolocation=()" always;
    add_header Referrer-Policy no-referrer always;
    add_header X-Content-Type-Options nosniff always;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
    add_header Cache-Control \$fogat_cache always;
    gzip on; gzip_types text/css text/javascript application/wasm application/manifest+json;
    location / { try_files \$uri /index.html; }
    location /assets/ { try_files \$uri =404; }
    location /relay/ {
        proxy_pass http://127.0.0.1:7490;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header Host \$host;
        proxy_read_timeout 90s;
        proxy_send_timeout 30s;
    }
}
map \$uri \$fogat_cache {
    ~^/assets/ "public, max-age=31536000, immutable";
    default no-cache;
}
N
ln -sf "$SITE" /etc/nginx/sites-enabled/
if ! nginx -t -q; then rm -f "/etc/nginx/sites-enabled/$HOST.conf"; echo "nginx does not accept it; it was taken out."; exit 1; fi
systemctl reload nginx
sleep 1; systemctl is-active fogat-relay
