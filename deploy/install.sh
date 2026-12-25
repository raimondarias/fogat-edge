#!/bin/bash
# Run on the server as root, after building. It can be run again to update.
set -euo pipefail
IP=${1:?public IPv4}
id fogat >/dev/null 2>&1 || useradd --system --home-dir /var/lib/fogat --shell /usr/sbin/nologin fogat
install -d -m 755 /opt/fogat/bin
install -d -m 750 -g fogat /etc/fogat
install -d -m 700 -o fogat -g fogat /var/lib/fogat
R=/opt/fogat/src/fogat-edge/target/release
install -m 755 $R/fogat-edge $R/fogat-auth /opt/fogat/bin/
if [ ! -f /etc/fogat/issuer.key ]; then
  /opt/fogat/bin/fogat-auth new-key /etc/fogat/issuer.key > /etc/fogat/issuer.pub
  chown fogat:fogat /etc/fogat/issuer.key
fi
if [ ! -f /etc/fogat/tls.pem ]; then
  # Until the real *.xero.lol certificate exists
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 60 -subj /CN=fogat-temporary \
    -addext "subjectAltName=DNS:*.xero.lol,IP:$IP" -addext "basicConstraints=critical,CA:FALSE" \
    -keyout /etc/fogat/tls.key -out /etc/fogat/tls.pem 2>/dev/null
  chown root:fogat /etc/fogat/tls.key; chmod 640 /etc/fogat/tls.key
fi
[ -f /etc/fogat/edge.json ] || cat > /etc/fogat/edge.json <<J
{ "ip": "$IP", "certificate": "/etc/fogat/tls.pem", "private_key": "/etc/fogat/tls.key", "issuer": "$(cat /etc/fogat/issuer.pub)" }
J
[ -f /etc/fogat/auth.json ] || cat > /etc/fogat/auth.json <<J
{ "listen": "127.0.0.1:7480", "database": "/var/lib/fogat/names.db", "issuer_key": "/etc/fogat/issuer.key",
  "regions": [{ "id": "mia", "city": "Miami", "host": "mia.xero.lol", "port": 7443 }] }
J
install -m 644 /opt/fogat/src/fogat-edge/deploy/*.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable fogat-auth fogat-edge
systemctl restart fogat-auth fogat-edge
