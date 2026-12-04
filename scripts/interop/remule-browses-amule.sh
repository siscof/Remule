#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# MIGRATION_PLAN.md 12.5: remule browses a stock aMule's shared files
# ("View Files", `remule browse`), as aMule's own browse does.
#
# A released amuled shares a folder, shown to everybody (SeeShare=0). It
# tells an eMule version, so remule asks for its folders (OP_ASKSHAREDDIRS)
# and then each folder's files (OP_ASKSHAREDFILESDIR); the file must come
# back under its folder with its hash and size. Then the same with
# obfuscation required by aMule: remule connects obfuscated for aMule's
# user hash (from its preferences.dat). Last, with SeeShare=2, aMule
# refuses and remule says so. Nothing touches the real network: everything
# runs on this machine's own address.
#
# Usage: scripts/interop/remule-browses-amule.sh
# Environment:
#   REMULE=target/release/remule   the remule binary
#   KEEP=1                         keep the work directory

set -uo pipefail

REMULE=$(realpath "${REMULE:-target/release/remule}")
AMULE_PORT=4662
EC_PORT=4712
EC_PASS=interop

for tool in amuled amulecmd; do
	command -v "$tool" >/dev/null || { echo "missing $tool (aMule's release tarball)"; exit 2; }
done
[ -x "$REMULE" ] || { echo "missing $REMULE (cargo build --release -p remule-cli)"; exit 2; }

WORK=$(mktemp -d)
CFG="$WORK/amule"
SHARE="$WORK/films"
mkdir -p "$CFG/Temp" "$CFG/Incoming" "$SHARE"

AMULE_PID=
stop_amule() {
	[ -n "$AMULE_PID" ] || return 0
	kill "$AMULE_PID" 2>/dev/null || true
	for _ in $(seq 1 20); do kill -0 "$AMULE_PID" 2>/dev/null || break; sleep 0.5; done
	kill -9 "$AMULE_PID" 2>/dev/null || true
	AMULE_PID=
}
cleanup() {
	stop_amule
	if [ "${KEEP:-0}" = "1" ]; then echo "kept $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

fail() {
	echo "FAIL: $*"
	echo "----- remule -----"
	cat "$WORK/browse.out" 2>/dev/null || true
	echo "----- aMule logfile -----"
	grep -v "External connection\|Connecting client: aMulecmd\|Access granted\|New external" \
		"$CFG/logfile" 2>/dev/null || true
	exit 1
}

cmd() { amulecmd -h 127.0.0.1 -p "$EC_PORT" -P "$EC_PASS" -c "$1" 2>&1; }

IP=$(python3 -c 'import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect(("10.255.255.255", 1))
print(s.getsockname()[0])' 2>/dev/null)
case "$IP" in
"" | 127.*) echo "no address but loopback"; exit 2 ;;
esac
echo "this machine: $IP"

NAME="remule-browses.bin"
head -c 300000 /dev/urandom >"$SHARE/$NAME"
HASH=$("$REMULE" hash "$SHARE/$NAME" | grep -m1 '^ed2k://' | cut -d'|' -f5 | tr 'a-f' 'A-F')
echo "shared: $NAME $HASH"
printf '%s\n' "$SHARE" >"$CFG/shareddir.dat"

# A stock aMule sharing the folder; `see` is SeeShare, `required` whether
# every peer must connect obfuscated.
start_amule() {
	local see=$1 required=$2
	cat >"$CFG/amule.conf" <<EOF
[eMule]
Nick=amule-browsed
Port=$AMULE_PORT
UDPPort=4672
UDPDisable=1
TempDir=$CFG/Temp
IncomingDir=$CFG/Incoming
FilterLanIPs=0
ConnectToKad=0
ConnectToED2K=0
Autoconnect=0
IPFilterAutoLoad=0
UPnPEnabled=0
GeoIPEnabled=0
GeoIPAutoUpdate=0
NewVersionCheck=0
SeeShare=$see
[Obfuscation]
IsClientCryptLayerSupported=1
IsCryptLayerRequested=1
IsClientCryptLayerRequired=$required
[ExternalConnect]
AcceptExternalConnections=1
ECAddress=127.0.0.1
ECPort=$EC_PORT
ECPassword=$(printf '%s' "$EC_PASS" | md5sum | cut -d' ' -f1)
EOF
	: >"$CFG/addresses.dat"
	amuled --config-dir="$CFG" >>"$WORK/amuled.log" 2>&1 &
	AMULE_PID=$!
	for _ in $(seq 1 60); do
		cmd "show shared" | grep -q "$NAME" && return 0
		sleep 1
	done
	fail "aMule did not share the file"
}

browse() { "$REMULE" browse "$IP:$AMULE_PORT" --config "$WORK/remule" --wait 30 "$@" >"$WORK/browse.out" 2>&1; }

# 1. Shown to everybody: by folder.
start_amule 0 0
browse || fail "remule could not browse aMule"
cat "$WORK/browse.out"
grep -q "shares 1 files" "$WORK/browse.out" || fail "not one file listed"
grep -qE "^[^ ].*:$" "$WORK/browse.out" || fail "the file is not listed under a folder"
grep -q "^  $HASH  300000  $NAME$" "$WORK/browse.out" || fail "the file, its hash or size is wrong"
stop_amule

# 2. Obfuscation required (aMule refuses any plain connection): remule
# connects obfuscated for aMule's hash.
start_amule 0 1
# preferences.dat keeps it without the eMule markers aMule puts on it
# (bytes 5 and 14: 14 and 111).
USER_HASH=$(python3 -c 'import sys
h = bytearray(open(sys.argv[1], "rb").read()[1:17])
h[5], h[14] = 14, 111
print(h.hex().upper())' "$CFG/preferences.dat")
echo "aMule's user hash: $USER_HASH"
browse --user "$USER_HASH" || fail "remule could not browse aMule obfuscated"
grep -q "^  $HASH  300000  $NAME$" "$WORK/browse.out" || fail "obfuscated: the file is not listed"
stop_amule

# 3. Shown to nobody: refused, and said so.
start_amule 2 0
browse && fail "remule listed the files of an aMule that shows nobody"
grep -q "does not show its shared files" "$WORK/browse.out" || fail "the refusal was not told"
stop_amule

echo "PASS: remule browsed a stock aMule by folder, plain and obfuscated, and was refused when aMule shows nobody"
