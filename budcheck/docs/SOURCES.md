# Sources

Checked on 2026-12-12.

## The vulnerabilities

- ERNW, Dennis Heinze and Frieder Steinmetz, "Bluetooth Headphone Jacking: Full Disclosure of Airoha RACE Vulnerabilities", 28 Dec 2025. https://insinuator.net/2025/12/bluetooth-headphone-jacking-full-disclosure-of-airoha-race-vulnerabilities
  - CVE-2025-20700 "Missing Authentication for GATT Services", CVE-2025-20701 "Missing Authentication for Bluetooth BR/EDR", CVE-2025-20702 "Critical Capabilities in Custom Protocol".
  - Attack chain: dump memory over RACE, find the link key in the connection table, spoof the headphones' address with that key, then use HFP against the phone (phone number, contacts and call history if shared, voice assistant, calls).
  - Timeline: Airoha told 25 Mar 2025, SDK update with mitigations to vendors 4 Jun 2025, full disclosure at 39C3 on 27 Dec 2025.
  - Patch status: no overall overview exists. Jabra and Marshall published firmware notes, Beyerdynamic ships a fix through its app, Sony gave no public status. The verified-affected list includes Sony (WH-1000XM4/XM5/XM6, WF-1000XM3/XM4/XM5 and others), Marshall, JBL, Bose, Jabra, Beyerdynamic, Jlab, Teufel, EarisMax and MoerLabs models.
  - The default RACE GATT service is `5052494D-2DAB-0341-6972-6F6861424C45` and Sony's is `dc405470-a351-4a59-97d8-2e2e3b207fbb`. Commands go to the TX characteristic and replies come back on RX.
- Airoha product security bulletin 2025. https://www.airoha.com/product-security-bulletin/2025
  - All three published 4 Aug 2025. Affected: AB156x, AB157x, AB158x, AB159x series (plus AB1627 for -20700 and -20702), Airoha IoT SDK for BT audio v5.5.0 and earlier, AB1561x/AB1562x/AB1563x SDK v3.3.1 and earlier. 20700 and 20701 rated High, 20702 Critical by Airoha.
- CVE record for CVE-2025-20702 (CNA: MediaTek), via OpenCVE. https://app.opencve.io/cve/CVE-2025-20702
  - CVSS 3.1 8.8, `AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`, CWE-306.

## Protocol details

ERNW RACE Toolkit, https://github.com/auracast-research/race-toolkit, read at commit `eec737d3cef3f6155c513c05eddadb07ee8e9197` (15 Jan 2026).

- `librace/constants.py`: `RACE_GET_BUILD_VERSION = 0x1E08`; type bytes `0x5A` command expecting a response, `0x5B` response, `0x5D` indication; `AIROHA_GATT_TX_UUID = 43484152-2DAB-3241-6972-6F6861424C45`, `AIROHA_GATT_RX_UUID = 43484152-2DAB-3141-6972-6F6861424C45`; Sony TX `bfd869fa-a3f2-4c2f-bcff-3eb1ec80cead`, RX `2a6b6575-faf6-418c-923f-ccd63a56d955`.
- `librace/transport.py`: the toolkit writes commands to `tx_char` and subscribes to notifications on `rx_char`. So TX (`...3241...`) is the one the host writes, RX (`...3141...`) is the one that notifies.
- `librace/packets.py`: header is `<BBHH`, i.e. head byte `0x05`, type, little-endian length, little-endian command id. Length counts the 2-byte id plus payload. `BuildVersion()` has no payload, so it packs to `05 5A 02 00 08 1E`.
- `librace/race.py`: replies can arrive in several notifications; the toolkit reassembles until it has `4 + length` bytes and waits for type `0x5B`, skipping indications.
- `race_toolkit.py` `command_buildversion`: prints `res[7:]` as UTF-8, so the reply payload is one status byte followed by the version text.
- `race_toolkit.py` `command_check` and the README: a found GATT RACE service marks CVE-2025-20700; the toolkit then tries a flash read for -20702. BudCheck does not do that read.

## Web Bluetooth

- Web Bluetooth implementation status. https://github.com/WebBluetoothCG/web-bluetooth/blob/main/implementation-status.md
  - Chrome on Android (6.0+), ChromeOS, macOS and Windows 10 supported; Edge since 79; Samsung Internet since 6.4; Opera on Android. Linux "partially implemented and not supported", behind the experimental web platform features flag. Firefox and Safari: not supported and no near-term plan. iOS: no implementation.
- MDN, `Bluetooth.requestDevice()`. https://developer.mozilla.org/en-US/docs/Web/API/Bluetooth/requestDevice
  - With `acceptAllDevices: true`, `optionalServices` must list the services the page wants to use. Throws `NotFoundError` when nothing is chosen, `SecurityError` on an insecure origin.
- Web Bluetooth GATT blocklist. https://github.com/WebBluetoothCG/registries/blob/master/gatt_blocklist.txt
  - None of the RACE service or characteristic UUIDs above are on it, so Chrome allows access.
