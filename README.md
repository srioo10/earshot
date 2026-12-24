# earshot

**Is somebody able to take over your Bluetooth headphones? Two tools to find out.**

Many headphones from Sony, JBL, Bose, Marshall, Jabra and others have a factory debug channel, called RACE, that was never locked. Without the 2025 updates, anyone in Bluetooth range can use it without pairing, copy the headphones' keys and pose as them to your phone. ERNW found it (CVE-2025-20700 to 20702).

## Check your headphones

**[Open BudCheck](https://srioo10.github.io/earshot/)** in Chrome or Edge, on Android, Windows, macOS or ChromeOS. Put the headphones in pairing mode, press the button and pick them from the list.

It asks them one harmless question, "which firmware version are you?". If they answer, the channel can be reached and it's time to update their firmware. Nothing is uploaded. [What each result means](budcheck/README.md).

## See an attack in Wireshark

`race.lua` is a plugin that reads this channel in a Bluetooth capture and marks the dangerous parts:

```
$ tshark -X lua_script:race.lua -r tests/fixtures/race_attack.pcap -Y race.risk
    8  localhost → 11:22:33:44:55:66  RACE  GET_LINK_KEY command, expects response [DANGEROUS]
    9  11:22:33:44:55:66 → localhost  RACE  GET_LINK_KEY reply [DANGEROUS, answered]
   10  localhost → 11:22:33:44:55:66  RACE  WRITE_ADDRESS command, expects response [DANGEROUS]
```

In frame 9 the headphones hand over their keys. (A made-up capture, with some columns left out.)

Try it on your own capture:

```bash
git clone https://github.com/srioo10/earshot
tshark -X lua_script:earshot/race.lua -r capture.pcap
```

To keep it, copy `race.lua` into the folder that `tshark -G folders` calls "Personal Lua Plugins". [Everything the plugin decodes](docs/plugin.md).

## Limits

- Neither tool has met real headphones with this channel yet. The tests use captures I made from the published research.
- The protocol was reverse-engineered, so some command names may be wrong.
- No answer doesn't prove they're safe. BudCheck can only look at Bluetooth Low Energy, and the channel also exists on classic Bluetooth.
- Firefox, Safari and iPhones can't run BudCheck, because their browsers can't use Bluetooth.

## Credit

The research is by Dennis Heinze and Frieder Steinmetz of ERNW. [Sources](docs/SOURCES.md).

The plugin is GPL-2.0-or-later, like Wireshark, and [could move into it one day](docs/UPSTREAM.md). BudCheck is [MIT](budcheck/LICENSE).
