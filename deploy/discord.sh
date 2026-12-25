#!/bin/bash
# Turns on signing in with Discord. Run on the server as root, after install.sh.
# The secret is typed here and stays here: it is not shown nor sent anywhere else.
set -euo pipefail
CONFIG=/etc/fogat/auth.json; SECRET=/etc/fogat/discord.secret; REDIRECT=https://auth.xero.lol/discord
read -rp "Client ID de Discord: " ID
[[ "$ID" =~ ^[0-9]{17,20}$ ]] || { echo "Eso no es un Client ID: son solo numeros."; exit 1; }
read -rsp "Client Secret (no se vera al pegarlo): " KEY; echo
[[ "$KEY" =~ ^[A-Za-z0-9_-]{20,64}$ ]] || { echo "Eso no parece un Client Secret."; exit 1; }
CODE=$(curl -sS -m 15 -o /dev/null -w '%{http_code}' https://discord.com/api/v10/oauth2/token \
  -K <(printf 'user = "%s:%s"\n' "$ID" "$KEY") -d grant_type=client_credentials -d scope=identify)
[ "$CODE" = 200 ] || { echo "Discord no acepta esos datos ($CODE). No he cambiado nada."; exit 1; }
(umask 077; printf '%s\n' "$KEY" > "$SECRET.new"); chown root:fogat "$SECRET.new"; chmod 640 "$SECRET.new"; mv "$SECRET.new" "$SECRET"
cp -p "$CONFIG" "$CONFIG.before-discord"
python3 - "$CONFIG" "$ID" "$SECRET" "$REDIRECT" <<'P'
import json,sys
path,who,secret,redirect=sys.argv[1:]
config=json.load(open(path))
config["discord"]={"client_id":who,"client_secret":secret,"redirect":redirect}
text=json.dumps(config,indent=2)+"\n"
open(path,"w").write(text)
P
systemctl restart fogat-auth; sleep 2
# A made-up trip: 400 is Discord being on, 404 is off
CODE=$(curl -sS -m 10 -o /dev/null -w '%{http_code}' "https://auth.xero.lol/discord?state=x&code=x" || true)
if [ "$CODE" != 400 ]; then
  cp -p "$CONFIG.before-discord" "$CONFIG"; systemctl restart fogat-auth
  echo "El servicio no arranco con Discord ($CODE). Lo he dejado como estaba."; exit 1
fi
echo "Listo: ya se puede entrar en Fogat con Discord."
