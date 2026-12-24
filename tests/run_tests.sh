#!/usr/bin/env bash
# Decode the synthetic fixtures with tshark and compare fields to what we expect.
set -u
cd "$(dirname "$0")/.."
FX=tests/fixtures
fail=0

# Fixtures on disk must match what the generator writes.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python3 tests/make_fixtures.py "$tmp"
for f in "$FX"/*.pcap; do
    cmp -s "$f" "$tmp/$(basename "$f")" || { echo "FAIL fixture out of date: $f"; fail=1; }
done

# check NAME EXPECTED tshark-args...
check() {
    local name=$1 want=$2
    shift 2
    local got
    got=$(tshark -X lua_script:race.lua "$@" 2>"$tmp/err")
    if grep -q "Lua" "$tmp/err"; then
        echo "FAIL $name: Lua error"; cat "$tmp/err"; fail=1
    elif [ "$got" != "$want" ]; then
        echo "FAIL $name"; diff <(echo "$want") <(echo "$got"); fail=1
    else
        echo "ok   $name"
    fi
}

F="-T fields -E separator=|"

check "heuristic on ATT values" "$(cat <<'EOF'
4|0x05|0x5a|2|0x1e08||
5||||||RACE packet continues in a later frame
6||||||RACE packet continues in a later frame
7|0x05|0x5b|115|0x1e08|ab158x_evb|
8|0x05|0x5a|8|0x0403||Reads flash, where link keys and firmware are kept
9|0x05|0x5d|10|0x0cd5||
10|0x05|0x5a|1|||Length below 2 (it must count the 2-byte command ID)
11|0x15|0x5a|4|0x1c08||Starts a firmware update,Bytes that do not start a RACE packet
EOF
)" -r $FX/race_gatt.pcap -Y race $F -e frame.number -e race.head -e race.type -e race.length \
    -e race.cmd -e race.build.soc -e _ws.expert.message

check "build version text" "$(cat <<'EOF'
0x00|ab158x_evb|SYNTHETIC_SDK_V1.0|2025/01/01 00:00:00 GMT +00:00
EOF
)" -r $FX/race_gatt.pcap -Y race.build.soc $F -e race.status -e race.build.soc -e race.build.sdk -e race.build.date

check "reassembled_in on two passes" "$(printf '5|7\n6|7')" \
    -r $FX/race_gatt.pcap -2 -Y race.reassembled_in $F -e frame.number -e race.reassembled_in

check "not RACE stays ATT" "" -r $FX/race_gatt.pcap -Y "frame.number==12 && race" $F -e frame.number

check "Decode As btatt.handle" "$(printf '7|0x1e08|ab158x_evb\n9|0x0cd5|')" \
    -r $FX/race_gatt.pcap --disable-protocol race_heur -d btatt.handle==0x0010,race \
    -Y race.cmd $F -e frame.number -e race.cmd -e race.build.soc

# Only the notifications map: Wireshark does not tie the write handle to its
# UUID in this synthetic capture, so the write is left to the heuristic.
check "GATT UUID after discovery" "$(printf '11|0x1e08|ab158x_evb')" \
    -r $FX/race_gatt_discovery.pcap --disable-protocol race_heur \
    -Y race.cmd $F -e frame.number -e race.cmd -e race.build.soc

check "RFCOMM Decode As, two packets in one frame" "$(printf '2|0x1e08,0x0cd5|\n3|0x1e08|ab158x_evb')" \
    -r $FX/race_rfcomm.pcap -d btl2cap.cid==0x0040,btrfcomm -d btrfcomm.dlci==42,race \
    -Y race.cmd $F -e frame.number -e race.cmd -e race.build.soc

check "text without a null byte stays in its field" "4|$(printf 'A%.0s' {1..16})|SDK|$(printf 'B%.0s' {1..48})|" \
    -r $FX/race_tricky.pcap -Y "frame.number==4" $F -e frame.number -e race.build.soc -e race.build.sdk -e race.build.date -e _ws.expert.message

check "an attack stands out" "$(cat <<'EOF'
8|0x0cc0|Reads Bluetooth link keys. With one, an attacker can pose as these headphones to the paired phone
9|0x0cc0|The device answered a dangerous command
10|0x1681|Writes memory, which can change what the running firmware does
EOF
)" \
    -r $FX/race_attack.pcap -Y race.risk $F -e frame.number -e race.cmd -e _ws.expert.message

check "empty reply is flagged" "5|Build version reply shorter than 113 data bytes" \
    -r $FX/race_tricky.pcap -Y "frame.number==5" $F -e frame.number -e _ws.expert.message

# The plugin and the BudCheck page read RACE with separate code, so they have to agree on the same bytes.
tshark -r $FX/race_gatt.pcap -Y "frame.number in {4,5,6,7}" -T fields -e btatt.value > "$tmp/values"
check "BudCheck reads the same reply" "$(node budcheck/tools/agree.mjs race.lua "$tmp/values")" \
    -r $FX/race_gatt.pcap -Y race.build.soc $F -e race.status -e race.build.soc -e race.build.sdk -e race.build.date

[ $fail -eq 0 ] && echo "all passed" || { echo "some checks failed"; exit 1; }
