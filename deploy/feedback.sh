#!/bin/bash
# Turns on the comments people send from Fogat. Run on the server as root, after install.sh.
# The webhook's address is read from the input and stays here: whoever has it can write in the channel.
set -euo pipefail
CONFIG=/etc/fogat/auth.json; SECRET=/etc/fogat/feedback.webhook
read -rsp "Webhook address (not shown): " URL; echo
[[ "$URL" =~ ^https://discord\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,80}$ ]] || { echo "That is not a Discord webhook."; exit 1; }
(umask 077; printf '%s\n' "$URL" > "$SECRET.new"); chown root:fogat "$SECRET.new"; chmod 640 "$SECRET.new"; mv "$SECRET.new" "$SECRET"
cp -p "$CONFIG" "$CONFIG.before-feedback"
python3 - "$CONFIG" "$SECRET" <<'P'
import json,sys
path,secret=sys.argv[1:]
config=json.load(open(path))
config["feedback"]=secret
text=json.dumps(config,indent=2)+"\n"
open(path,"w").write(text)
P
systemctl restart fogat-auth; sleep 2
# Too short: 400 is the comments being on, 404 is off
CODE=$(curl -sS -m 10 -o /dev/null -w '%{http_code}' https://auth.xero.lol/v1/feedback -d '{"kind":"bug","text":"x"}' || true)
if [ "$CODE" != 400 ]; then
  cp -p "$CONFIG.before-feedback" "$CONFIG"; systemctl restart fogat-auth
  echo "It did not start with the comments ($CODE). Left as it was."; exit 1
fi
echo "Ready."
