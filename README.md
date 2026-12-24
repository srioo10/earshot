# earshot

Many Bluetooth headphones from Sony, JBL, Bose, Marshall, Jabra and others have a factory debug channel called RACE that was never locked. On firmware without the 2025 fixes, anyone in Bluetooth range can use it without pairing, copy the headphones' keys and pose as them to your phone (CVE-2025-20700 to 20702, found by ERNW). There are two tools here for it:

- **[BudCheck](https://srioo10.github.io/earshot/)** tells you if your own headphones answer on that channel. It's a web page, you press one button.
- **`race.lua`** is a Wireshark plugin that shows what somebody did over that channel, and marks the attack.

```
$ tshark -X lua_script:race.lua -r tests/fixtures/race_attack.pcap -Y race.risk
    8  localhost → 11:22:33:44:55:66  RACE  GET_LINK_KEY command, expects response [DANGEROUS]
    9  11:22:33:44:55:66 → localhost  RACE  GET_LINK_KEY reply [DANGEROUS, answered]
   10  localhost → 11:22:33:44:55:66  RACE  WRITE_ADDRESS command, expects response [DANGEROUS]
```

That's a made-up capture with some columns left out. Frame 9 is the bad one: the headphones handed over their keys.

Both tools are read-only. The plugin never sends anything, and BudCheck sends one harmless question, "which firmware version are you?". Neither has seen a RACE reply from real headphones yet. The one pair BudCheck was tried on didn't have the channel.

## Check your own headphones

Open **[srioo10.github.io/earshot](https://srioo10.github.io/earshot/)** in Chrome or Edge on Android, Windows, macOS or ChromeOS. Firefox, Safari and iPhones can't talk to Bluetooth devices from a page.

Put the headphones in pairing mode, press the button and pick them from the list. Nothing is uploaded: the page may not contact any server after it has loaded, and the browser enforces that. [Its own README](budcheck/README.md) says what each result means and what it can't see.

The rest of this page is about the Wireshark plugin.

## What the plugin shows

For every RACE packet it adds an "Airoha RACE" tree with these fields:

- `race.head`: 0x05 for normal traffic, 0x15 for firmware update (FOTA) traffic.
- `race.type`: 0x5A command that expects a response, 0x5B response, 0x5C command with no response, 0x5D indication.
- `race.length`: the length field, which counts the command ID and the data.
- `race.cmd`: the command ID, with a name when it is known (GET_BUILD_VERSION, STORAGE_PAGE_READ, READ_ADDRESS, GET_LINK_KEY, the FOTA commands and others).
- `race.data`: the bytes after the command ID.
- `race.risk`: on commands that read link keys, flash or memory, write or erase them, or start and commit a firmware update, what an attacker gets out of it. The command is a warning in Wireshark's expert info, and an answer from the device is an error, so `Analyze > Expert Information` lists every one in a capture. The makers' own app uses some of these for updates, so look at who is asking.

A GET_BUILD_VERSION reply is also decoded as text into `race.status`, `race.build.soc`, `race.build.sdk` and `race.build.date`, and the three strings go into the Info column. They are useful for telling which device and firmware a capture came from.

RACE does not mark fragments. When a reply is longer than the ATT MTU, the device cuts it into several notifications, and only the first one carries the header. The plugin follows the length field across frames on the same handle and direction, and decodes the whole packet in the frame that completes it. Earlier frames show "RACE fragment, n of m bytes", and `race.reassembled_in` points at the last frame. RFCOMM payloads that hold several RACE packets are split into each of them.

Expert info flags a length below 2 (it must at least count the 2-byte command ID), a length above 4096 (treated as noise rather than reassembled), a build version reply that is too short, and bytes after a packet that do not start another one.

## How it finds RACE traffic

- Over BLE without any setup. Wireshark has no heuristic hook inside ATT, so a postdissector looks at every ATT value (`btatt.value`) and decodes values that start with a RACE header (head 0x05 or 0x15, then type 0x5A to 0x5D). It also continues any packet that is waiting for more bytes on that handle. Turn it off with `--disable-protocol race_heur` or under Analyze > Enabled Protocols.
- By UUID. If the capture holds GATT discovery, Wireshark knows which handle is the Airoha or Sony TX or RX characteristic and hands the value straight to the plugin. If it holds SDP, the same works for the Airoha, Sony, Bose and Beyerdynamic RFCOMM service UUIDs.
- By Decode As. Pick "RACE" for a `btatt.handle` or `btrfcomm.dlci` value. On the command line that is `-d btatt.handle==0x0010,race` or `-d btrfcomm.dlci==42,race` (DLCI 42 is server channel 21, the usual RACE channel).

## Install

Copy `race.lua` into your personal Lua plugins folder and restart Wireshark.

- Linux and macOS: `~/.local/lib/wireshark/plugins/`
- Windows: `%APPDATA%\Wireshark\plugins\`

`tshark -G folders` prints the exact path as "Personal Lua Plugins". To try it without installing, load it for one run:

```
git clone https://github.com/srioo10/earshot
tshark -X lua_script:earshot/race.lua -r capture.pcap
```

## Example

This is tshark 4.6.10 reading `tests/fixtures/race_gatt.pcap`, a synthetic capture (see Tests below), with `-O race` so only the RACE tree is expanded. The build version reply arrives in three notifications, frames 5 to 7:

```
$ tshark -X lua_script:race.lua -r tests/fixtures/race_gatt.pcap -O race -Y 'frame.number in {4, 5, 7}'
Frame 4: Packet, 18 bytes on wire (144 bits), 18 bytes captured (144 bits)
Airoha RACE, GET_BUILD_VERSION, Command, expects response
    Head: Normal (0x05)
    Type: Command, expects response (0x5a)
    Length: 2
    Command: GET_BUILD_VERSION (0x1e08)
Frame 5: Packet, 62 bytes on wire (496 bits), 62 bytes captured (496 bits)
RACE fragment, 50 of 119 bytes
    RACE fragment: 055b7300081e006162313538785f65766200000000000053594e5448455449435f53444b5f56312e30000000000000000000
    [Expert Info (Chat/Reassemble): RACE packet continues in a later frame]
Frame 7: Packet, 31 bytes on wire (248 bits), 31 bytes captured (248 bits)
Airoha RACE, GET_BUILD_VERSION, Response
    Head: Normal (0x05)
    Type: Response (0x5b)
    Length: 115
    Command: GET_BUILD_VERSION (0x1e08)
    Data: 006162313538785f6576620000…
    Status: 0x00
    SoC name: ab158x_evb
    SDK version: SYNTHETIC_SDK_V1.0
    Build date: 2025/01/01 00:00:00 GMT +00:00
Reassembled from frames 5, 6, 7
```

The Bluetooth layers above RACE and some expert detail lines are cut here, and the long data line is shortened. The summary line for frame 7 reads:

```
7 6.000000 11:22:33:44:55:66 () → localhost () RACE 31 Rcvd Handle Value Notification, Handle: 0x0010 (Unknown) GET_BUILD_VERSION reply [ab158x_evb SYNTHETIC_SDK_V1.0 2025/01/01 00:00:00 GMT +00:00]
```

## Tests

`tests/make_fixtures.py` writes the pcap files in `tests/fixtures/`. They are synthetic: the script makes up every byte, using the layouts from the sources, and none of it came from a real device. They use link type 201 (Bluetooth HCI H4 with pseudo-header) and cover a split build version reply, the white paper's sample STORAGE_PAGE_READ, an indication, a length of 1, trailing junk, a non-RACE notification, GATT discovery, a link key attack and RFCOMM.

`tests/run_tests.sh` checks that the fixtures match the generator, then runs tshark over them and compares the decoded fields with what is expected. It covers the heuristic, two-pass reassembly, Decode As on ATT and RFCOMM, and the UUID path. The plugin and BudCheck read RACE with separate code, so the script also gives both the same bytes and fails if they disagree. That check needs Node.js. CI runs the same script on Ubuntu with tshark from the Wireshark stable PPA.

```
bash tests/run_tests.sh
```

## Limits

- The protocol is reverse-engineered and so is everything here. Command names come from the ERNW white paper and race-toolkit and may be wrong. Only the build version reply is decoded in detail. Other data stays as bytes.
- The plugin has only been run against synthetic captures. It has not seen traffic from a real device.
- USB HID transport (report 0x06 or 0x07, then a 2-byte length) is not decoded.
- Reassembly trusts the length field. A lost fragment or a false heuristic match merges unrelated bytes into one packet until the length is used up. Lengths above 4096 are not reassembled, which bounds the damage, but a real packet that long would not be decoded either.
- With `tshark -2` and no display filter, Wireshark does not give Lua the ATT values on the first pass, so the heuristic only runs on the second pass. Packets are still decoded, but `race.reassembled_in` stays empty. Adding any display filter, such as `-Y race`, fixes it. The UUID and Decode As paths are not affected. The Wireshark GUI has not been tested.
- In the synthetic discovery capture, Wireshark maps the notification handle to its UUID but not the write handle, so host writes there are decoded by the heuristic instead. Real captures may behave differently.

## Status

Version 0.2.0, a prototype. All tests pass, but they run on synthetic captures only. The plugin has not yet decoded traffic from a real headset. No date is set for a real-device capture, because it needs a headset that uses RACE. Until then, treat the command names and the reassembly as untested against real hardware.

## Credit

The protocol work is by Dennis Heinze and Frieder Steinmetz of ERNW: White Paper 74 and the race-toolkit. See `docs/SOURCES.md` for what came from where, and for the check that no Wireshark dissector for RACE existed before this one.

## License

The plugin is GPL-2.0-or-later, the same license as Wireshark. That keeps the code free to be turned into a built-in dissector and merged upstream. `docs/UPSTREAM.md` describes what that would take. BudCheck, everything in `budcheck/`, is [MIT](budcheck/LICENSE).
