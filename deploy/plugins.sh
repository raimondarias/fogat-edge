#!/bin/bash
# Run on the server as root: makes every day the lists of plugins for Altay and
# Endstone that Fogat reads in catalog.xero.lol/files. It can be run again to
# update. Needs the script of Fogat in /opt/fogat/src/Fogat/scripts.
set -euo pipefail
SCRIPT=/opt/fogat/src/Fogat/scripts/bedrock-plugins.py; HOME_OF=/var/lib/fogat-plugins
[ -s "$SCRIPT" ] || { echo "There is no $SCRIPT."; exit 1; }
id fogat-plugins >/dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin fogat-plugins
# Of root: whoever broke into it could not change what it runs.
install -D -m 644 "$SCRIPT" /opt/fogat/bin/bedrock-plugins.py
install -d -m 755 -o fogat-plugins -g fogat-plugins "$HOME_OF"
for NAME in altay endstone; do
  FILE=/opt/fogat/files/$NAME-plugins.json
  if [ -f "$FILE" ] && [ ! -L "$FILE" ]; then
    install -m 644 -o fogat-plugins -g fogat-plugins "$FILE" "$HOME_OF/$NAME-plugins.json"
  fi
  ln -sfn "$HOME_OF/$NAME-plugins.json" "$FILE"
done
DIR=$(dirname "$0")
install -m 644 "$DIR/fogat-plugins.service" "$DIR/fogat-plugins.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now fogat-plugins.timer
