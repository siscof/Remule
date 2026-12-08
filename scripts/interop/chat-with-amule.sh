#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# MIGRATION_PLAN.md 13: remuled and the C++ amuled chat, each driven over
# EC as remule-gui drives it (remule-ec's `chat_check` example).
#
# Both daemons run on this machine, on its own address, connected to no
# network; each finds the other by the user hash its preferences tell and
# its address. One writes, the other sees the message come (the peer's
# OP_MESSAGE, kept in its chat sessions) and answers; the first sees the
# answer. Then the other way round: who opens the connection changes. The
# message filters that would hold a stranger's first message (captchas,
# secure identification) are off on both. Then, each time from a fresh
# start of both, with captchas asked of strangers: the one that writes
# first is sent a captcha, answers it wrong, is told so, and its message
# is never shown; once each way.
#
# Usage: scripts/interop/chat-with-amule.sh
# Environment:
#   REMULED=target/release/remuled                    remuled
#   AMULED=amuled                                     the C++ daemon
#   CHAT_CHECK=target/release/examples/chat_check     remule-ec's chat_check
#   KEEP=1                                            keep the work directory

set -uo pipefail

REMULED=$(realpath "${REMULED:-target/release/remuled}")
AMULED=${AMULED:-amuled}
CHAT_CHECK=$(realpath "${CHAT_CHECK:-target/release/examples/chat_check}")
PASS=chat
R_TCP=4663
R_EC=4713
A_TCP=4662
A_EC=4712

for b in "$REMULED" "$CHAT_CHECK"; do
	[ -x "$b" ] || { echo "missing $b (cargo build --release)"; exit 2; }
done
command -v "$AMULED" >/dev/null || { echo "missing $AMULED"; exit 2; }

IP=$(python3 -c 'import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect(("10.255.255.255", 1))
print(s.getsockname()[0])' 2>/dev/null)
case "$IP" in
"" | 127.*) echo "no address but loopback"; exit 2 ;;
esac
echo "this machine: $IP"

WORK=$(mktemp -d)
PIDS=()
cleanup() {
	for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
	sleep 1
	for p in "${PIDS[@]}"; do kill -9 "$p" 2>/dev/null || true; done
	if [ "${KEEP:-0}" = "1" ]; then echo "kept $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

fail() {
	echo "FAIL: $*"
	for d in remuled amuled; do
		echo "----- $d (tail) -----"
		cat "$WORK/$d.log" "$WORK/$d/logfile" 2>/dev/null | tail -40
	done
	exit 1
}

# An aMule config directory: no network, the EC listener, the chat filters
# off but the captchas when `captchas` is 1.
config() {
	local dir=$1 nick=$2 tcp=$3 ec=$4 captchas=$5
	rm -rf "$dir"
	mkdir -p "$dir/Temp" "$dir/Incoming" "$dir/share"
	cat >"$dir/amule.conf" <<EOF
[eMule]
Nick=$nick
Port=$tcp
UDPPort=$((tcp + 10))
UDPDisable=1
TempDir=$dir/Temp
IncomingDir=$dir/Incoming
FilterLanIPs=0
ConnectToKad=0
ConnectToED2K=0
Autoconnect=0
IPFilterAutoLoad=0
UPnPEnabled=0
GeoIPEnabled=0
GeoIPAutoUpdate=0
NewVersionCheck=0
FilterMessages=1
MessagesFromFriendsOnly=0
MessageFromValidSourcesOnly=0
AdvancedSpamFilter=$captchas
MessageUseCaptchas=$captchas
[ExternalConnect]
AcceptExternalConnections=1
ECAddress=127.0.0.1
ECPort=$ec
ECPassword=$(printf '%s' "$PASS" | md5sum | cut -d' ' -f1)
EOF
	: >"$dir/addresses.dat"
	printf '%s\n' "$dir/share" >"$dir/shareddir.dat"
}

# Both daemons, fresh; up once each answers EC.
start() {
	local captchas=$1
	config "$WORK/remuled" remuled-chat "$R_TCP" "$R_EC" "$captchas"
	config "$WORK/amuled" amuled-chat "$A_TCP" "$A_EC" "$captchas"
	"$REMULED" --config-dir "$WORK/remuled" >"$WORK/remuled.log" 2>&1 &
	PIDS+=($!)
	"$AMULED" --config-dir "$WORK/amuled" --log-stdout >"$WORK/amuled.log" 2>&1 &
	PIDS+=($!)
	for port in "$R_EC" "$A_EC"; do
		for _ in $(seq 60); do
			(exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break
			sleep 1
		done
	done
	sleep 2
}

stop() {
	for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
	for p in "${PIDS[@]}"; do
		for _ in $(seq 20); do kill -0 "$p" 2>/dev/null || break; sleep 0.5; done
		kill -9 "$p" 2>/dev/null || true
	done
	PIDS=()
}

start 0
echo "--- remuled writes first ---"
"$CHAT_CHECK" "$IP" "$R_EC" "$PASS" "$R_TCP" "$A_EC" "$PASS" "$A_TCP" || fail "remuled to amuled"
echo "--- amuled writes first ---"
# remuled kept its session (amuled closed its own): its new messages join it.
"$CHAT_CHECK" "$IP" "$A_EC" "$PASS" "$A_TCP" "$R_EC" "$PASS" "$R_TCP" || fail "amuled to remuled"
stop

echo "--- captchas: remuled writes first ---"
start 1
"$CHAT_CHECK" "$IP" "$R_EC" "$PASS" "$R_TCP" "$A_EC" "$PASS" "$A_TCP" captcha || fail "remuled solving amuled's captcha"
stop
echo "--- captchas: amuled writes first ---"
start 1
"$CHAT_CHECK" "$IP" "$A_EC" "$PASS" "$A_TCP" "$R_EC" "$PASS" "$R_TCP" captcha || fail "amuled solving remuled's captcha"
stop
echo "PASS: remuled and amuled chatted, each writing first, and asked each other captchas"
