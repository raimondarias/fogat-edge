#!/bin/bash
# Web maps at https://<name>.xero.lol/map and the ports of their own that
# servers may have. Run as root after install.sh. It can be run again.
set -euo pipefail
ZONE=xero.lol; HERE=$(cd "$(dirname "$0")" && pwd); LIST=/var/lib/fogat-maps/pages
install -d -m 755 /var/lib/fogat-maps
chown -R fogat-maps:fogat-maps /var/lib/fogat-maps
install -m 755 "$HERE/map-pages.py" /opt/fogat/bin/map-pages
cat > /etc/systemd/system/fogat-maps.service <<U
[Unit]
Description=Fogat: pages that maps under xero.lol may have
After=network-online.target
[Service]
Type=oneshot
User=fogat-maps
Group=fogat-maps
ReadWritePaths=/var/lib/fogat-maps
# What it downloads must never get near these
InaccessiblePaths=/var/lib/fogat /etc/fogat
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
TimeoutStartSec=15min
ExecStart=/opt/fogat/bin/map-pages $LIST
Nice=19
MemoryMax=512M
ProtectSystem=strict
ProtectHome=yes
NoNewPrivileges=yes
U
cat > /etc/systemd/system/fogat-maps.timer <<U
[Unit]
Description=Fogat: looks for new versions of the maps every six hours
[Timer]
OnCalendar=*-*-* 00/6:20
RandomizedDelaySec=1200
Persistent=true
[Install]
WantedBy=timers.target
U
systemctl daemon-reload
systemctl start fogat-maps.service || echo "Some versions could not be read; it will try again by itself."
[ -s "$LIST" ] || { echo "There is no list of pages: nothing else was changed."; exit 1; }
systemctl enable --now fogat-maps.timer

cp -p /etc/fogat/edge.json "/etc/fogat/edge.json.before-maps"
python3 -I - "$LIST" <<'P'
import json, os, sys
p = "/etc/fogat/edge.json"; c = json.load(open(p)); c.update(maps="127.0.0.1:7481", pages=sys.argv[1])
s = os.stat(p); open(p + ".new", "w").write(json.dumps(c, indent=2) + "\n"); os.chown(p + ".new", s.st_uid, s.st_gid); os.chmod(p + ".new", s.st_mode & 0o777); os.replace(p + ".new", p)
P
systemctl restart fogat-edge; sleep 1; systemctl is-active -q fogat-edge || { cp -p /etc/fogat/edge.json.before-maps /etc/fogat/edge.json; systemctl restart fogat-edge; echo "The edge does not accept it; everything is as it was."; exit 1; }

install -d -m 755 /etc/nginx/fogat-names
SITE=/etc/nginx/sites-available/maps.$ZONE.conf
cat > "$SITE" <<N
# Exact names, such as auth.$ZONE, come before this one.
server {
    listen 80;
    listen [::]:80;
    server_name *.$ZONE;
    return 301 https://\$host\$request_uri;
}
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name *.$ZONE;
    ssl_certificate /etc/letsencrypt/live/fogat-$ZONE/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/fogat-$ZONE/privkey.pem;
    access_log off;
    client_max_body_size 1k;
    # The files of the invitation page, once join.sh has run
    include /etc/nginx/fogat-names/*.conf;
    location / {
        proxy_pass http://127.0.0.1:7481;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header Cookie "";
        proxy_read_timeout 120s;
    }
}
N
ln -sf "$SITE" /etc/nginx/sites-enabled/
if ! nginx -t -q; then rm -f "/etc/nginx/sites-enabled/maps.$ZONE.conf"; echo "nginx does not accept it; it was taken out."; exit 1; fi
systemctl reload nginx
ufw allow 27000:27999/tcp comment 'Fogat ports' >/dev/null
ufw allow 27000:27999/udp comment 'Fogat ports' >/dev/null
echo "ready"
