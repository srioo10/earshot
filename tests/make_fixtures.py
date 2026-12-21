#!/usr/bin/env python3
"""Write the synthetic pcap fixtures in tests/fixtures/.

Every byte here is made up by this script. None of it was captured from a
real device. The RACE layouts follow ERNW White Paper 74 section 4 and the
race-toolkit source (see docs/SOURCES.md).

Link type 201 (BLUETOOTH_HCI_H4_WITH_PHDR): a 4-byte big-endian direction
(0 = host to controller, 1 = controller to host), then the H4 packet.
"""
import struct
import sys
from pathlib import Path

OUT = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parent / "fixtures")
ACL_HANDLE = 0x0040
SENT, RECV = 0, 1

AIROHA_TX = "43484152-2DAB-3241-6972-6F6861424C45"  # host writes here
AIROHA_RX = "43484152-2DAB-3141-6972-6F6861424C45"  # device notifies here
TX_HANDLE, RX_HANDLE = 0x000E, 0x0010


def race(head, type_, cmd, data=b""):
    return struct.pack("<BBHH", head, type_, len(data) + 2, cmd) + data


def build_version_reply():
    soc = b"ab158x_evb".ljust(16, b"\0")
    sdk = b"SYNTHETIC_SDK_V1.0".ljust(48, b"\0")
    date = b"2025/01/01 00:00:00 GMT +00:00".ljust(48, b"\0")
    return race(0x05, 0x5B, 0x1E08, b"\x00" + soc + sdk + date)


def acl(direction, l2cap_cid, payload):
    l2 = struct.pack("<HH", len(payload), l2cap_cid) + payload
    h4 = b"\x02" + struct.pack("<HH", ACL_HANDLE | 0x2000, len(l2)) + l2
    return struct.pack(">I", direction) + h4


def att(direction, opcode, handle, value):
    return acl(direction, 0x0004, struct.pack("<BH", opcode, handle) + value)


def write_cmd(value):
    return att(SENT, 0x52, TX_HANDLE, value)


def notify(value):
    return att(RECV, 0x1B, RX_HANDLE, value)


def uuid128_le(text):
    return bytes.fromhex(text.replace("-", ""))[::-1]


def le_connect():
    """HCI LE Connection Complete, so Wireshark tracks the ACL handle."""
    ev = struct.pack("<BBHBB6sHHHB", 0x01, 0x00, ACL_HANDLE, 0x00, 0x00,
                     bytes.fromhex("665544332211"), 24, 0, 400, 0)
    return struct.pack(">I", RECV) + bytes([0x04, 0x3E, len(ev)]) + ev


def discovery():
    """Characteristic discovery so Wireshark can map handles to Airoha UUIDs."""
    # One declaration per response, as a client walking the handle range sees.
    out = []
    for start, handle, props, uuid in ((0x0001, TX_HANDLE, 0x0C, AIROHA_TX),
                                       (TX_HANDLE + 1, RX_HANDLE, 0x10, AIROHA_RX)):
        out.append(acl(SENT, 0x0004, struct.pack("<BHHH", 0x08, start, 0xFFFF, 0x2803)))
        decl = struct.pack("<HBH", handle - 1, props, handle) + uuid128_le(uuid)
        out.append(acl(RECV, 0x0004, struct.pack("<BB", 0x09, 21) + decl))
    return out


def fcs(data):
    """GSM 07.10 FCS (reflected CRC-8, poly 0x07)."""
    crc = 0xFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xE0 if crc & 1 else crc >> 1
    return 0xFF - crc


def rfcomm(direction, dlci, payload, cr):
    addr = (dlci << 2) | (cr << 1) | 1
    hdr = bytes([addr, 0xEF]) + (bytes([len(payload) << 1 | 1]) if len(payload) < 128
                                 else struct.pack("<H", len(payload) << 1))
    return acl(direction, 0x0040, hdr + payload + bytes([fcs(hdr[:2])]))


def pcap(path, packets):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 201))
        for i, p in enumerate(packets):
            f.write(struct.pack("<IIII", 1735689600 + i, 0, len(p), len(p)) + p)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    reply = build_version_reply()  # 119 bytes, sent as 50 + 50 + 19
    mtu = [le_connect(), acl(SENT, 0x0004, struct.pack("<BH", 0x02, 247)), acl(RECV, 0x0004, struct.pack("<BH", 0x03, 247))]
    gatt = mtu + [
        write_cmd(race(0x05, 0x5A, 0x1E08)),                            # 1 GET_BUILD_VERSION
        notify(reply[:50]), notify(reply[50:100]), notify(reply[100:]),  # 2-4 split reply
        write_cmd(race(0x05, 0x5A, 0x0403, bytes.fromhex("000100000000"))),  # 5 WP figure 6
        notify(race(0x05, 0x5D, 0x0CD5, b"\x00\x00" + bytes(6))),       # 6 indication
        write_cmd(bytes.fromhex("055a01000304")),                       # 7 length 1, malformed
        write_cmd(race(0x15, 0x5A, 0x1C08, b"\x01\x00") + b"\xde\xad"),  # 8 trailing bytes
        notify(b"\x00\x01\x02\x03"),                                    # 9 not RACE
    ]
    pcap(OUT / "race_gatt.pcap", gatt)
    pcap(OUT / "race_gatt_discovery.pcap", gatt[:3] + discovery() + gatt[3:7])
    # Replies a broken or hostile device could send.
    full = race(0x05, 0x5B, 0x1E08, b"\x00" + b"A" * 16 + b"SDK".ljust(48, b"\0") + b"B" * 48)
    pcap(OUT / "race_tricky.pcap", mtu + [
        notify(full),                                                   # 4 text fields filled to the end, no null byte
        notify(race(0x05, 0x5B, 0x1E08)),                               # 5 reply with no data at all
    ])
    # The attack from the white paper: which firmware is this, then the link keys. The key is made up.
    pcap(OUT / "race_attack.pcap", mtu + [
        write_cmd(race(0x05, 0x5A, 0x1E08)),                            # 4
        notify(reply[:50]), notify(reply[50:100]), notify(reply[100:]),  # 5-7
        write_cmd(race(0x05, 0x5A, 0x0CC0)),                            # 8 GET_LINK_KEY
        notify(race(0x05, 0x5B, 0x0CC0, b"\x00" + bytes(range(22)))),    # 9 and the answer
        write_cmd(race(0x05, 0x5A, 0x1681, bytes(8))),                  # 10 WRITE_ADDRESS, no answer
    ])
    # RFCOMM on L2CAP CID 0x0040, DLCI 42 (server channel 21, the usual RACE channel).
    pcap(OUT / "race_rfcomm.pcap", [
        le_connect(),
        rfcomm(SENT, 42, race(0x05, 0x5A, 0x1E08) + race(0x05, 0x5A, 0x0CD5, b"\x00"), 1),
        rfcomm(RECV, 42, reply, 0),
    ])


if __name__ == "__main__":
    main()
