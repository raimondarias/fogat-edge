#!/bin/zsh
# starts the edge and one agent per "PC"
cd /private/tmp/ntest; IP=192.168.100.5; export PROTO_TOKEN=$(openssl rand -hex 16); mkdir -p st logs
pkill -x edge; pkill -x agent; sleep .5
nohup proto/target/debug/edge $IP 25599 19132 7443 st > logs/edge.log 2>&1 &
for i in {1..20}; do grep -q ready logs/edge.log 2>/dev/null && break; sleep .2; done
SHOW_SDP=1 nohup proto/target/debug/agent $IP:7443 st/edge.der alfa.xero.lol 127.0.0.1:25701 19141 > logs/a.log 2>&1 &
nohup proto/target/debug/agent $IP:7443 st/edge.der beta.xero.lol 127.0.0.1:25702 19142 > logs/b.log 2>&1 &
sleep 1.5; cat logs/*.log
