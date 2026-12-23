#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# NAT traversal with aMule-org's own: two LowID clients, one aMule built
# with uTP, QUIC and NAT traversal, one remule, meet through an ed2k-server
# hole punch (fake_ed2k_server.py with FAKE_LOWID=1) and move a file over
# uTP or QUIC, never TCP: neither can reach the other's TCP port, since
# both are LowID.
#
# Each client runs in a network namespace of its own on a bridge, the
# server on the bridge itself (10.77.0.1, aMule 10.77.0.2, remule
# 10.77.0.3): aMule refuses loopback peers (IsGoodIP), and the NAT-T paths
# key on the peer's IP, so the two must not share one. As a normal user it
# runs in a user namespace (unshare -r); as root in a plain one. Nothing
# touches the real network.
#
# DIRECTION=remule-downloads (default): aMule shares, remule asks the
#   server for the hole punch (the requester) and dials.
# DIRECTION=amule-downloads: remule shares, aMule is the requester.
# PREFER=0|1: aMule's NatTPreferredTransport (0 QUIC first, 1 uTP first).
# REMULE_PREFER=0|1: remule's (--natt-utp-first).
# ROUTE=holepunch (default): ed2k-server's LowID hole punch (0x9F, 0x60,
#   0x61). ROUTE=natcb: a Lugdunum NAT callback instead (0xA6 server-way
#   to the server's UDP obfuscation port, forwarded as TCP 0x37, and the
#   reverse callback the same way). ROUTE=natcb-udp: the same, with the
#   server's quick path: the reverse callback comes to the requester,
#   whose own request is recent, over UDP as 0xA7, obfuscated the server
#   way (it must be taken at least once).
# EXPECT=QUIC|uTP: the transport remule must report the stream on (by
#   default the requester's preference: QUIC, or uTP with 1).
#
# Usage: scripts/interop/natt-with-amule.sh
# Environment:
#   REMULE=target/release/remule   the remule binary
#   AMULE_DIR=                     where amuled and amulecmd are (else PATH)
#   SIZE=12000000                  bytes to share
#   TIMEOUT=180                    seconds the download gets
#   KEEP=1                         keep the work directory
#   AMULE_IP=10.77.0.2 REMULE_IP=10.77.0.3
#                                  the clients' addresses (/24 of the
#                                  server's): swapped, aMule's SYN
#                                  arbitration takes its other branch

set -uo pipefail

if [ -z "${NATT_IN_NS:-}" ]; then
	if [ "$(id -u)" = 0 ]; then
		exec env NATT_IN_NS=1 unshare -n bash "$0" "$@"
	fi
	exec env NATT_IN_NS=1 unshare -rn bash "$0" "$@"
fi

REMULE=$(realpath "${REMULE:-target/release/remule}")
SIZE=${SIZE:-12000000}
TIMEOUT=${TIMEOUT:-180}
DIRECTION=${DIRECTION:-remule-downloads}
PREFER=${PREFER:-0}
REMULE_PREFER=${REMULE_PREFER:-0}
ROUTE=${ROUTE:-holepunch}
NATCB=0
QUICK=0
case "$ROUTE" in
holepunch) SERVER_MODE=FAKE_LOWID ;;
natcb) SERVER_MODE=FAKE_NATCB NATCB=1 ;;
natcb-udp) SERVER_MODE=FAKE_NATCB NATCB=1 QUICK=1 ;;
*) echo "ROUTE: holepunch, natcb or natcb-udp"; exit 2 ;;
esac
if [ -z "${EXPECT:-}" ]; then
	EXPECT=QUIC
	if [ "$NATCB" = 1 ]; then
		# Both sides dial, each in its own order, and the hello's hash
		# order keeps one stream: their common preference, or either.
		if [ "$PREFER" != "$REMULE_PREFER" ]; then
			EXPECT=either
		elif [ "$PREFER" = 1 ]; then
			EXPECT=uTP
		fi
	else
		[ "$DIRECTION" = amule-downloads ] && [ "$PREFER" = 1 ] && EXPECT=uTP
		[ "$DIRECTION" = remule-downloads ] && [ "$REMULE_PREFER" = 1 ] && EXPECT=uTP
	fi
fi
REMULE_FLAGS=(--debug-log)
[ "$REMULE_PREFER" = 1 ] && REMULE_FLAGS+=(--natt-utp-first)
[ -n "${AMULE_DIR:-}" ] && PATH="$AMULE_DIR:$PATH"
HERE=$(dirname "$(realpath "$0")")
SERVER=10.77.0.1
AMULE=${AMULE_IP:-10.77.0.2}
REMULE_IP=${REMULE_IP:-10.77.0.3}
SERVER_PORT=4242
AMULE_PORT=4662
REMULE_PORT=4663
EC_PORT=4712
EC_PASS=interop

for tool in amuled amulecmd; do
	command -v "$tool" >/dev/null || { echo "missing $tool (aMule-org built with NAT traversal)"; exit 2; }
done
[ -x "$REMULE" ] || { echo "missing $REMULE (cargo build --release -p remule-cli)"; exit 2; }
grep -q 'ed2k-ai-natt-quic-v1' "$(command -v amuled)" || { echo "amuled has no NAT traversal (QUIC)"; exit 2; }

WORK=$(mktemp -d)
CFG="$WORK/amule"
mkdir -p "$CFG/Temp" "$CFG/Incoming" "$WORK/remule-share"

PIDS=()
NS=()
cleanup() {
	for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
	# Whatever still runs from the work directory (an amuled, a remule),
	# however it was started; the directory goes only once they are gone.
	pkill -TERM -f -- "$WORK" 2>/dev/null || true
	for _ in 1 2 3 4 5; do
		pgrep -f -- "$WORK" >/dev/null || break
		sleep 1
	done
	for p in "${PIDS[@]}" "${NS[@]}"; do kill -9 "$p" 2>/dev/null || true; done
	pkill -KILL -f -- "$WORK" 2>/dev/null || true
	if [ "${KEEP:-0}" = "1" ]; then echo "kept $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

fail() {
	echo "FAIL: $*"
	# An amuled that died says why on its stdout, not in its log file (an
	# ngtcp2 assertion, a crash report).
	echo "----- amuled -----"
	if [ -n "${AMULED_PID:-}" ] && kill -0 "$AMULED_PID" 2>/dev/null; then
		echo "amuled still running"
	elif [ -n "${AMULED_PID:-}" ]; then
		echo "amuled is gone"
	fi
	tail -40 "$WORK/amuled.log" 2>/dev/null || true
	echo "----- fake server -----"
	cat "$WORK/server.log" 2>/dev/null || true
	echo "----- remule (NAT-T and connections) -----"
	grep -E 'NAT|natt|punch|uTP|QUIC|0x6[012]|connected|accepted|handshake' "$WORK/remule.log" 2>/dev/null | tail -80 || true
	echo "----- remule (tail) -----"
	tail -40 "$WORK/remule.log" 2>/dev/null || true
	echo "----- aMule logfile -----"
	grep -v "External connection\|Connecting client: aMulecmd\|Access granted\|New external" \
		"$CFG/logfile" 2>/dev/null | tail -120 || true
	exit 1
}

# The bridge, the server's address on it, and a namespace per client.
ip link set lo up
ip link add br0 type bridge
ip addr add "$SERVER/24" dev br0
ip link set br0 up
for host in "$AMULE" "$REMULE_IP"; do
	unshare -n sleep infinity &
	pid=$!
	NS+=("$pid")
	sleep 0.3
	n=${host##*.}
	ip link add "v$n" type veth peer name eth0 netns "$pid"
	ip link set "v$n" master br0 up
	nsenter -t "$pid" -n sh -c "ip link set lo up && ip addr add $host/24 dev eth0 && ip link set eth0 up"
done
in_amule() { nsenter -t "${NS[0]}" -n "$@"; }
in_remule() { nsenter -t "${NS[1]}" -n "$@"; }
# For a command started with `&`: the subshell becomes it, so $! is the
# program itself and the cleanup's kill reaches it.
bg_amule() { exec nsenter -t "${NS[0]}" -n "$@"; }
bg_remule() { exec nsenter -t "${NS[1]}" -n "$@"; }
# The bridge forwards once its ports leave the learning state.
for _ in $(seq 1 30); do
	in_remule ping -c1 -W1 "$AMULE" >/dev/null 2>&1 && break
	sleep 1
done

# Every datagram between the clients, for the obfuscation check (and a
# failure's post mortem): the bridge sees them all.
if command -v tcpdump >/dev/null; then
	tcpdump -Z root -i br0 -U -w "$WORK/natt.pcap" udp >/dev/null 2>&1 &
	PIDS+=($!)
fi

# This amulecmd reads the password from stdin (no -P).
cmd() { printf '%s\n' "$EC_PASS" | in_amule amulecmd -h 127.0.0.1 -p "$EC_PORT" --password-stdin -c "$1" 2>&1; }

NAME="natt-with-amule.bin"
if [ "$DIRECTION" = remule-downloads ]; then
	SRC="$CFG/Incoming/$NAME"
else
	SRC="$WORK/remule-share/$NAME"
fi
head -c "$SIZE" /dev/urandom >"$SRC"
LINK=$("$REMULE" hash "$SRC" | grep -m1 '^ed2k://')
HASH=$(printf '%s\n' "$LINK" | cut -d'|' -f5 | tr 'A-F' 'a-f')
echo "link: $LINK"

env "$SERVER_MODE=1" FAKE_NATCB_QUICK="$QUICK" python3 "$HERE/fake_ed2k_server.py" "$SERVER" "$SERVER_PORT" >"$WORK/server.log" 2>&1 &
PIDS+=($!)
sleep 0.5

# aMule with NAT traversal: UDP on, LAN peers allowed, obfuscation offered.
cat >"$CFG/amule.conf" <<EOF
[eMule]
Nick=amule-natt
Port=$AMULE_PORT
UDPPort=4672
UDPDisable=0
TempDir=$CFG/Temp
IncomingDir=$CFG/Incoming
FilterLanIPs=0
ConnectToKad=0
ConnectToED2K=1
Autoconnect=0
Reconnect=0
IPFilterAutoLoad=0
UPnPEnabled=0
GeoIPEnabled=0
GeoIPAutoUpdate=0
NewVersionCheck=0
MaxUpload=0
NatTPreferredTransport=$PREFER
LogLevel=debug
[Obfuscation]
IsClientCryptLayerSupported=1
IsCryptLayerRequested=1
IsClientCryptLayerRequired=0
[ExternalConnect]
AcceptExternalConnections=1
ECAddress=127.0.0.1
ECPort=$EC_PORT
ECPassword=$(printf '%s' "$EC_PASS" | md5sum | cut -d' ' -f1)
IpFilterClients=0
IpFilterServers=0
[Debug]
VerboseDebug=1
Cat_ED2k Client=1
Cat_Local Client Protocol=1
Cat_Remote Client Protocol=1
Cat_ClientUDPSocket=1
Cat_ListenSocket=1
Cat_DownloadQueue=1
Cat_Servers=1
Cat_Source Routes=1
EOF
python3 - "$SERVER" "$SERVER_PORT" "$CFG/server.met" <<'PY'
import socket, struct, sys
ip, port, path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
open(path, "wb").write(struct.pack("<BI", 0x0E, 1) + socket.inet_aton(ip) + struct.pack("<HI", port, 0))
PY
: >"$CFG/addresses.dat"
bg_amule amuled --config-dir="$CFG" >"$WORK/amuled.log" 2>&1 &
AMULED_PID=$!
PIDS+=("$AMULED_PID")
up=0
for _ in $(seq 1 60); do
	cmd status | grep -q "Succeeded" && { up=1; break; }
	sleep 1
done
[ "$up" = 1 ] || fail "amuled did not come up"
in_amule amuled --version 2>/dev/null | sed -n 1p || true

if [ "$DIRECTION" = remule-downloads ]; then
	for _ in $(seq 1 60); do
		cmd "show shared" | grep -q "$NAME" && break
		sleep 1
	done
	cmd "show shared" | grep -q "$NAME" || fail "aMule did not share the file"
fi
cmd "connect $SERVER:$SERVER_PORT" >/dev/null

start=$(date +%s)
if [ "$DIRECTION" = remule-downloads ]; then
	# aMule offers on its once-a-minute republish tick.
	for _ in $(seq 1 150); do
		grep -qs "offered .*$HASH" "$WORK/server.log" && break
		sleep 1
	done
	grep -qs "offered .*$HASH" "$WORK/server.log" || fail "aMule did not offer the file"
	echo "aMule offered the file"
	REMULE_TRACE=1 RUST_LOG=${RUST_LOG:-debug} in_remule "$REMULE" download "$LINK" --server "$SERVER:$SERVER_PORT" \
		--temp "$WORK/remule-temp" --incoming "$WORK/remule-incoming" --config "$WORK/remule-config" \
		--port "$REMULE_PORT" --udp-port 4673 --allow-lan "${REMULE_FLAGS[@]}" --duration "$TIMEOUT" --status-every 15 \
		>"$WORK/remule.log" 2>&1
	echo "remule exited with $? after $(($(date +%s) - start))s"
	DONE="$WORK/remule-incoming/$NAME"
	WAY=connected
else
	REMULE_TRACE=1 RUST_LOG=${RUST_LOG:-debug} bg_remule "$REMULE" download --server "$SERVER:$SERVER_PORT" \
		--share "$WORK/remule-share" \
		--temp "$WORK/remule-temp" --incoming "$WORK/remule-incoming" --config "$WORK/remule-config" \
		--port "$REMULE_PORT" --udp-port 4673 --allow-lan "${REMULE_FLAGS[@]}" --duration "$TIMEOUT" --status-every 15 \
		>"$WORK/remule.log" 2>&1 &
	RPID=$!
	PIDS+=("$RPID")
	for _ in $(seq 1 90); do
		grep -qs "offered .*$HASH" "$WORK/server.log" && break
		sleep 1
	done
	grep -qs "offered .*$HASH" "$WORK/server.log" || fail "remule did not offer the file"
	echo "remule offered the file"
	cmd "add $LINK" >/dev/null
	DONE="$CFG/Incoming/$NAME"
	for _ in $(seq 1 "$TIMEOUT"); do
		[ -f "$DONE" ] && cmp -s "$DONE" "$SRC" && break
		sleep 1
	done
	echo "aMule finished after $(($(date +%s) - start))s"
	kill "$RPID" 2>/dev/null
	wait "$RPID" 2>/dev/null
	WAY=accepted
fi

if [ "$ROUTE" = holepunch ]; then
	grep -qs '0x9F' "$WORK/server.log" || fail "no client sent the server a 0x9F keepalive"
	grep -qs -- '-> 0x61' "$WORK/server.log" || fail "the server never coordinated a hole punch"
else
	grep -qs -- '-> 0x37' "$WORK/server.log" || fail "the server never forwarded a NAT callback"
	grep -s -- '-> 0x37' "$WORK/server.log"
fi
echo "--- remule's streams with aMule ---"
grep -s "^$AMULE:[0-9]* \(connected\|accepted\)" "$WORK/remule.log" | sort | uniq -c
grep -qs "^$AMULE:[0-9]* \(connected\|accepted\), [a-z]*, TCP" "$WORK/remule.log" &&
	fail "a TCP stream between two LowIDs"
if [ "$EXPECT" != either ]; then
	# The requester dials; in a callback both do.
	[ "$NATCB" = 1 ] && WAY='\(connected\|accepted\)'
	grep -qs "^$AMULE:[0-9]* $WAY, [a-z]*, $EXPECT\$" "$WORK/remule.log" ||
		fail "remule never had a $EXPECT stream with aMule"
fi
# What carried the file: a callback has both sides dial, so a stream of
# the other transport may come up too; the data must go on the expected
# one alone (packets of 1000 bytes or more, by the carrier on each line).
echo "--- large packets by carrier ---"
grep -oE "^$AMULE:[0-9]+/(uTP|QUIC)#[0-9]+ (->|<-) 0x[0-9a-f]+/0x[0-9a-f]+ [0-9]{4,} bytes" "$WORK/remule.log" |
	sed -E 's#^[^/]*/([A-Za-z]+)\#.*#\1#' | sort | uniq -c | tee "$WORK/carriers.txt"
if [ "$EXPECT" = either ]; then
	[ "$(wc -l <"$WORK/carriers.txt")" = 1 ] || fail "file data on no transport, or on both"
	EXPECT=$(awk '{print $2}' "$WORK/carriers.txt")
else
	grep -q " $EXPECT\$" "$WORK/carriers.txt" || fail "no file data on $EXPECT"
	grep -v " $EXPECT\$" "$WORK/carriers.txt" | grep -q . && fail "file data on another transport than $EXPECT"
fi
[ -f "$DONE" ] || fail "the file was not finished in ${TIMEOUT}s"
cmp -s "$DONE" "$SRC" || fail "the finished file differs"
# What carried the stream: NAT-T frames between the clients' UDP ports,
# plain (0xB2 0x01 ...) or obfuscated, and any other datagram.
if command -v tcpdump >/dev/null; then
	python3 "$HERE/natt_pcap_summary.py" "$WORK/natt.pcap" "$AMULE" "$REMULE_IP" | tee "$WORK/pcap.txt"
	# A capture that saw nothing checks nothing.
	[ -s "$WORK/pcap.txt" ] || fail "the capture saw no datagram between the clients"
	# Both know their public IP (the server reports it) and the other's
	# hash (the 0x61 vouches for it): nothing goes plain.
	grep -q ', plain$' "$WORK/pcap.txt" && fail "a NAT-T datagram went plain"
fi
if [ "$QUICK" = 1 ]; then
	grep -q -- '-> 0xA7' "$WORK/server.log" || fail "the server's quick path (0xA7 over UDP) was never taken"
	echo "--- the server's forwards ---"
	grep -o -- '-> 0x[0-9A-F]*' "$WORK/server.log" | sort | uniq -c
fi
echo "PASS: $DIRECTION over $EXPECT through $ROUTE, $SIZE bytes"
