#!/bin/bash
# Run on the server as root: the invitation page, at https://<name>.xero.lol and
# at join.xero.lol for the links that carry everything. It is only files, always
# ours; what each server says comes from the edge as data. It can be run again to
# update. Needs the certificate that domain.sh gets and the site that maps.sh
# makes. The page is expected in /opt/fogat/src/join.
set -euo pipefail
HOST=join.xero.lol; CERT=/etc/letsencrypt/live/fogat-xero.lol; WWW=/opt/fogat/join
[ -s /opt/fogat/src/join/index.html ] || { echo "The page is not in /opt/fogat/src/join."; exit 1; }
rm -rf "$WWW.new"; mkdir -p "$WWW.new"
cp -r /opt/fogat/src/join/. "$WWW.new/"
rm -rf "$WWW.new/tests" "$WWW.new/package.json"
chmod -R a+rX "$WWW.new"
SITE=/etc/nginx/sites-available/$HOST.conf; NAMES=/etc/nginx/fogat-names/page.conf
grep -q 'include /etc/nginx/fogat-names/' /etc/nginx/sites-available/maps.xero.lol.conf || { echo "Run maps.sh first."; exit 1; }
install -d -m 755 /etc/nginx/fogat-names
HEADERS=$(cat <<'N'
        add_header Content-Security-Policy "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' https://cdn.modrinth.com; connect-src 'self' https://api.modrinth.com; frame-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'" always;
        add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
        add_header Referrer-Policy no-referrer always;
        add_header X-Content-Type-Options nosniff always;
        add_header Cache-Control no-cache always;
        types { text/html html; text/css css; text/javascript js; image/x-icon ico; image/png png; application/json json; }
        gzip on; gzip_types text/css text/javascript application/json;
N
)
[ -f "$NAMES" ] && cp -p "$NAMES" "$NAMES.old"
cat > "$NAMES" <<N
    location = / {
        root $WWW;
$HEADERS
        try_files /index.html =404;
    }
    # Only these: the rest, such as /map/ and /invite/, is asked to the edge
    location ~ ^/(?:(?:page|view|invite)\.js|style\.css|favicon\.ico|(?:locales/[A-Za-z-]+\.json)|(?:scenes/[a-z]+\.png))\$ {
        root $WWW;
$HEADERS
        try_files \$uri =404;
    }
N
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
    root $WWW;
    types { text/html html; text/css css; text/javascript js; image/x-icon ico; image/png png; application/json json; }
    # It only asks Modrinth about mods
    add_header Content-Security-Policy "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' https://cdn.modrinth.com; connect-src 'self' https://api.modrinth.com; form-action 'none'; base-uri 'none'; frame-ancestors 'none'" always;
    add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
    add_header Referrer-Policy no-referrer always;
    add_header X-Content-Type-Options nosniff always;
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header Cache-Control no-cache always;
    gzip on; gzip_types text/css text/javascript application/json;
    location = / { try_files /index.html =404; }
    location / { try_files \$uri =404; }
}
N
rm -rf "$WWW.old"; [ -d "$WWW" ] && mv "$WWW" "$WWW.old"
mv "$WWW.new" "$WWW"
ln -sf "$SITE" /etc/nginx/sites-enabled/
if ! nginx -t -q; then
    rm -f "/etc/nginx/sites-enabled/$HOST.conf" "$NAMES"; [ -f "$NAMES.old" ] && mv "$NAMES.old" "$NAMES"
    echo "nginx does not accept it; it was taken out."; exit 1
fi
systemctl reload nginx; rm -rf "$WWW.old" "$NAMES.old"
echo "ready"
