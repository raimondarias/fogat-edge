#!/bin/bash
# Points xero.lol's names to this server and gets their certificate.
# Asks for a Cloudflare token that can only edit the DNS of xero.lol.
# The site at xero.lol itself and any other record are left as they are.
set -euo pipefail
ZONE=xero.lol; IP=${1:?public IPv4}; REGION=${2:?region id, such as mia}
INI=/etc/fogat/cloudflare.ini
if [ ! -s "$INI" ]; then
  read -rsp "Cloudflare token for $ZONE (not shown): " TOKEN; echo
  (umask 077; printf 'dns_cloudflare_api_token = %s\n' "$TOKEN" > "$INI")
else
  TOKEN=$(sed 's/.*= //' "$INI")
fi
api() { # the token goes through stdin, never in the process list
  curl -sS -X "$1" "https://api.cloudflare.com/client/v4$2" -H "Content-Type: application/json" \
    -H @<(printf 'Authorization: Bearer %s\n' "$TOKEN") ${3:+--data "$3"}
}
ID=$(api GET "/zones?name=$ZONE" | python3 -c 'import json,sys; r=json.load(sys.stdin); print(r["result"][0]["id"] if r.get("success") and r["result"] else "")')
if [ -z "$ID" ]; then rm -f "$INI"; echo "The token does not work for $ZONE. Check its permissions (Zone / DNS / Edit) and try again."; exit 1; fi
for NAME in "auth" "$REGION" "*"; do
  FOUND=$(api GET "/zones/$ID/dns_records?name=$NAME.$ZONE" | python3 -c 'import json,sys; print(" ".join(r["type"]+":"+r["content"] for r in json.load(sys.stdin)["result"]))')
  if [ -z "$FOUND" ]; then
    api POST "/zones/$ID/dns_records" "{\"type\":\"A\",\"name\":\"$NAME.$ZONE\",\"content\":\"$IP\",\"ttl\":300,\"proxied\":false}" |
      python3 -c 'import json,sys; r=json.load(sys.stdin); sys.exit(0 if r["success"] else str(r["errors"]))'
    echo "Created $NAME.$ZONE"
  elif [ "$FOUND" = "A:$IP" ]; then echo "$NAME.$ZONE was already there"
  else echo "$NAME.$ZONE already points somewhere else ($FOUND). Left as it is; have a look at it."; exit 1; fi
done
dpkg -s python3-certbot-dns-cloudflare >/dev/null 2>&1 || apt-get install -y -qq python3-certbot-dns-cloudflare >/dev/null
cat > /opt/fogat/bin/new-certificate <<'H'
#!/bin/bash
set -e
install -m 640 -g fogat-edge "$RENEWED_LINEAGE/privkey.pem" /etc/fogat/tls.key
install -m 644 "$RENEWED_LINEAGE/fullchain.pem" /etc/fogat/tls.pem
nginx -t -q && systemctl reload nginx || true
H
chmod 755 /opt/fogat/bin/new-certificate
certbot certonly --non-interactive --agree-tos --register-unsafely-without-email --cert-name fogat-$ZONE \
  --dns-cloudflare --dns-cloudflare-credentials "$INI" --dns-cloudflare-propagation-seconds 30 \
  -d "*.$ZONE" --deploy-hook /opt/fogat/bin/new-certificate
RENEWED_LINEAGE=/etc/letsencrypt/live/fogat-$ZONE /opt/fogat/bin/new-certificate
SITE=/etc/nginx/sites-available/auth.$ZONE.conf
cat > "$SITE" <<N
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name auth.$ZONE;
    ssl_certificate /etc/letsencrypt/live/fogat-$ZONE/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/fogat-$ZONE/privkey.pem;
    access_log off;
    client_max_body_size 8k;
    # What people attach to a comment
    location = /v1/feedback/files {
        client_max_body_size 9m;
        proxy_pass http://127.0.0.1:7480;
        proxy_read_timeout 90s;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header Host \$host;
    }
    location / {
        proxy_pass http://127.0.0.1:7480;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header Host \$host;
    }
}
N
ln -sf "$SITE" /etc/nginx/sites-enabled/
if ! nginx -t -q; then rm -f "/etc/nginx/sites-enabled/auth.$ZONE.conf"; echo "nginx does not accept it; it was taken out."; exit 1; fi
systemctl reload nginx
sed -i "s/\"host\": *\"[^\"]*\"/\"host\": \"$REGION.$ZONE\"/" /etc/fogat/auth.json
systemctl restart fogat-auth fogat-edge
sleep 2; curl -sS -m 10 --resolve "auth.$ZONE:443:$IP" "https://auth.$ZONE/" && echo " - ready"
