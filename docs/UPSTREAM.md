# Turning this into a built-in Wireshark dissector

This is what it would take to get RACE support into the official Wireshark tree. It was checked on 12 December 2026 against the Wireshark Developer's Guide, section 3.10 "Contribute Your Changes" (https://www.wireshark.org/docs/wsdg_html_chunked/ChSrcContribute.html), and against `doc/README.dissector` and the `tools/` folder at Wireshark master commit 194d72ee22a7.

## What Wireshark asks for

- Merge requests go through GitLab. You fork https://gitlab.com/wireshark/wireshark, keep the fork public, push a branch to it and open a merge request against `master`. Tick "Allow commits from members who can merge to the target branch" so maintainers can rebase it. Nobody pushes to the main repository directly.
- New dissectors should be built in, as C files in `epan/dissectors`, rather than plugins, unless they are large or generated.
- The license should be GPL-2.0-or-later. This plugin already uses it, so the field tables and logic can be carried over.
- The first line of the commit message is short and starts with the protocol name, for example `RACE: Add Airoha RACE dissector`. A blank line and a wrapped description follow.
- AI help must be disclosed. If an AI tool was used, the commit needs an `Assisted-by:` trailer (for example `Assisted-by: Claude`), and the merge request should say the same. `tools/validate-commit.py` warns when a message credits an AI some other way. This plugin was written with Claude, so an upstream commit would need that trailer. It is the one place where Wireshark's rules differ from how this repository's commits are written.
- Enable the hooks with `git config core.hooksPath tools/git_hooks`. The pre-commit hook runs Wireshark's API and formatting checks.
- Fuzz test the dissector (https://wiki.wireshark.org/FuzzTesting, `tools/fuzz-test.sh`).
- Provide a sample capture. `doc/README.dissector` says "Normally a new dissector won't be accepted without a sample capture!" Captures go on the SampleCaptures wiki page or attached to a GitLab issue that links the merge request. The synthetic fixtures in this repository might do as a start, but a capture from a real device would be much stronger. Recording one means connecting to a device, which is outside what this project does.
- Optionally, add a wiki page for the protocol through https://gitlab.com/wireshark/editor-wiki.

## Porting work

1. Write `epan/dissectors/packet-race.c` with `proto_register_race()` and `proto_reg_handoff_race()`, and add it to `epan/dissectors/CMakeLists.txt`. The header fields become `hf_register_info` entries. The two strings tables become `value_string` arrays, and the reply strings use `FT_STRINGZPAD`, which is meant for NUL-padded fixed fields.
2. Expert info maps one to one onto `ei_register_info` entries.
3. Registration in the handoff function:
   - `dissector_add_string("bluetooth.uuid", ...)` for the four GATT characteristic UUIDs and the vendor RFCOMM UUIDs, as the Lua code does now.
   - `dissector_add_for_decode_as("btatt.handle", ...)` and `dissector_add_for_decode_as("btrfcomm.dlci", ...)`.
4. Replace the postdissector heuristic. `packet-btatt.c` has no heuristic dissector list today. A clean upstream version would add one (`register_heur_dissector_list` in btatt, tried on values it cannot otherwise decode) in a separate merge request first, then register RACE with `heur_dissector_add("btatt", ...)`. Without that, RACE would decode only through UUIDs and Decode As, which is a reasonable smaller first step.
5. Replace the Lua reassembly. `packet-btatt.c` already reassembles values for dissectors in the `btatt.handle` table when they set `pinfo->desegment_offset` and `pinfo->desegment_len`. For the UUID path and for RFCOMM, the dissector would use Wireshark's reassembly API (`reassembly_table`, `fragment_add_seq_next`, `process_reassembled_data`), keyed by connection, handle or DLCI, and direction. That gives correct results on every pass and in the GUI, which the Lua version only manages in part.
6. Add a test to `test/suite_dissection.py` with a capture in `test/captures`, checking a few fields with tshark, much as `tests/run_tests.sh` does here.
7. Run `tools/check_dissector.py`, `tools/check_typed_item_calls.py`, `tools/check_spelling.py`, `tools/checkhf.pl` and `tools/checkfiltername.pl` on the new file.
8. Add an entry to the release notes under new protocols.

## Open questions for reviewers

- Whether a protocol known only from reverse engineering is acceptable with names taken from a white paper and a third-party tool. This is a guess: other reverse-engineered protocols are in the tree, so it is probably fine with sources cited in the file header.
- Whether to call it "RACE" or "Airoha RACE". The filter name `race` is short and not taken in tshark 4.6.10, but `airoha_race` would be clearer.
- Whether the USB HID transport (report 0x06 or 0x07 with a 2-byte length) should be in the same merge request. It would hook into `usbhid`, which this plugin does not do.
