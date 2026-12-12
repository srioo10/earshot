# Sources

Everything the dissector knows about RACE comes from the two sources below. Both are reverse-engineering work, so names and layouts can be wrong. Airoha has not published a specification.

## ERNW White Paper 74

Dennis Heinze and Frieder Steinmetz, "ERNW White Paper 74 - Airoha RACE: Bluetooth Headphone Vulnerabilities", version 1.0, 27 December 2025.
https://static.ernw.de/whitepaper/ERNW_White_Paper_74_1.0.pdf
Overview page: https://ernw-research.de/en/whitepapers/issue-74.html

Used from section 4 ("The RACE Protocol"):

- 4.2, figure 5: the 6-byte header. Head (1 byte), type (1 byte), length (2 bytes), command ID (2 bytes), then data. Head 0x05 is normal traffic and 0x15 is firmware update (FOTA) traffic. Type 0x5A is a request that expects a response and 0x5B is a response.
- 4.2, figure 6: the sample `05 5A 0800 0304 0001 0000 0000`. Its length 0x0008 covers the 2-byte command ID plus 6 data bytes, which is how the dissector reads the length field. Fields are little-endian.
- 4.3, command table: 0x1E08 GET_BUILD_VERSION, 0x0403 STORAGE_PAGE_READ, 0x1680 READ_ADDRESS, 0x1681 WRITE_ADDRESS, 0x0CD5 GET_BD_ADDRESS.
- 4.3.1, figure 7: the GET_BUILD_VERSION reply holds three fixed, NUL-padded strings. SoC name is 16 bytes, SDK version 48 bytes and build date 48 bytes.
- 4.4.1: USB HID transport. Report 0x06 carries requests and 0x07 carries responses, each followed by a 2-byte length.
- 4.4.2: RFCOMM UUIDs for the common SPP service, Airoha, Sony, Bose and Beyerdynamic. Most devices use RFCOMM server channel 21.
- 4.4.3: GATT service 5052494D-2DAB-0341-6972-6F6861424C45, TX characteristic 43484152-2DAB-3241-6972-6F6861424C45, RX characteristic 43484152-2DAB-3141-6972-6F6861424C45, and the Sony service DC405470-A351-4A59-97D8-2E2E3B207FBB with TX BFD869FA-A3F2-4C2F-BCFF-3EB1EC80CEAD and RX 2A6B6575-FAF6-418C-923F-CCD63A56D955. Packets longer than the MTU are cut at the MTU with no extra header, and the receiver reassembles them by the length field.

## race-toolkit

auracast-research/race-toolkit, commit eec737d3cef3f6155c513c05eddadb07ee8e9197 (15 January 2026).
https://github.com/auracast-research/race-toolkit

Used from:

- `librace/constants.py`: the full command ID list (adds READ_SDK_VERSION 0x0301, STORAGE_PAGE_PROGRAM 0x0402, STORAGE_PARTITION_ERASE 0x0404, GET_LINK_KEY 0x0CC0 and the FOTA commands 0x1C00 to 0x1C0A), the type values (0x5C is a command that expects no response, 0x5D is an indication) and all GATT and RFCOMM UUIDs.
- `librace/packets.py`: header packing (`<BBHH`, length = payload + 2) and the request and response layouts.
- `librace/race.py`: the receive loop, which reassembles a packet by reading the header length and appending later chunks. The dissector does the same.
- `race_toolkit.py`: the build version reply is printed from byte 7 on, so one status byte sits between the header and the three strings. The white paper's figure 7 does not show that byte.

## Where the sources disagree

- Type 0x5C and 0x5D. race-toolkit calls 0x5C "command, no response" and 0x5D "indication". The serialist terminal plugin listed below calls 0x5C "indication" and 0x5D "log". The dissector follows race-toolkit because it was written by the white paper's authors.
- race-toolkit also lists TRSPX GATT UUIDs, with a note that they were never seen in the wild. The white paper does not mention them, and the dissector does not register them.

## Prior work checked (12 December 2026)

No Wireshark dissector for RACE was found.

- Wireshark master (commit 194d72ee22a7, 12 December 2026): no RACE dissector in `epan/dissectors` or `plugins`. "Airoha" appears only in the OUI table and the Bluetooth company ID table. The Airoha GATT UUIDs are not in any table.
- Local tshark 4.6.10: `tshark -G protocols` lists nothing for RACE or Airoha.
- Wireshark GitLab: no merge request or issue mentions Airoha. Merge requests that match "RACE" are about race conditions.
- GitHub: many projects talk RACE to headphones (race-toolkit, PairFree, devicePEQ, several vendor control apps). None is a Wireshark dissector. The closest is a Lua codec in TheBigShoe/serialist (`crates/serialist-plugins/assets/plugins/airoha-race/plugin.lua`), which is a plugin for a serial terminal, not for Wireshark. GitHub code search does not index the Wireshark mirror, so the Wireshark check above relied on a clone of the source.

## Wireshark internals relied on

Read in the Wireshark master source, then confirmed by running tshark 4.6.10:

- `packet-btatt.c` registers the `btatt.handle` table (Decode As) and calls the `bluetooth.uuid` string table with the attribute's 128-bit UUID once GATT discovery has mapped the handle. It has no heuristic dissector list, which is why the heuristic here runs as a postdissector.
- `packet-bluetooth.c`, `print_numeric_bluetooth_uuid`: 128-bit UUIDs are printed in lowercase with dashes, so the dissector registers them that way.
- `packet-btrfcomm.c` registers the `btrfcomm.dlci` table (Decode As) and also tries `bluetooth.uuid` with the service UUID from SDP.
