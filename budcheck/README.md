# BudCheck

BudCheck is a single web page that tells you whether your own Bluetooth earbuds or headphones answer the Airoha RACE debug protocol over Bluetooth LE. RACE is the protocol behind CVE-2025-20700, CVE-2025-20701 and CVE-2025-20702, which ERNW disclosed in 2025.

![BudCheck on a phone-sized screen in mock mode, showing the "answered a RACE command" result](docs/screenshot-mock.png)

The screenshot is the page's mock mode (`?mock=vulnerable`). No real device was involved.

## What it checks

You pick your device in the browser's Bluetooth chooser. The page connects to it, looks for the two known RACE GATT services (Airoha's default one and the one Sony uses), and if one is there it sends a single "get build version" command and waits for the reply.

## How to use it

Web Bluetooth only works in some browsers. Per the [Web Bluetooth implementation status](https://github.com/WebBluetoothCG/web-bluetooth/blob/main/implementation-status.md):

| Works | Does not work |
| --- | --- |
| Chrome on Android 6.0 or later | Firefox, any platform |
| Chrome on Windows 10 or later, macOS and ChromeOS | Safari, any platform |
| Edge 79 or later on desktop | Every browser on iPhone and iPad |
| Samsung Internet 6.4 or later, Opera on Android | Chrome on Linux, unless `chrome://flags/#enable-experimental-web-platform-features` is on |

Then, in one of the browsers that works:

1. Put the earbuds in pairing mode, or at least turn them on and keep them close.
2. Close the maker's app so it is not holding the connection.
3. Press "Check my earbuds" and pick the device.

The page has to be served over https or from localhost. To run it yourself, from this folder:

```sh
python3 -m http.server 8000
# open http://localhost:8000
```

It's online at [srioo10.github.io/earshot](https://srioo10.github.io/earshot/).

## What a result means

- **Answered a RACE command.** The device replied to the version request, so RACE is reachable over Bluetooth LE from your phone or computer. On firmware without the 2025 fixes, ERNW showed that anyone in Bluetooth range can use RACE without pairing to read memory, take the device's pairing keys and pose as it to your phone. Update the firmware through the maker's app, check again, and keep the earbuds off or in their case when you are not using them. Unpair them from phones and laptops you no longer use. The page talks through your browser, which may reuse your existing pairing, and fixed firmware may still answer a harmless version request, so this is a strong reason to update, not proof of a breach.
- **RACE service visible but no answer.** The service is there but the version request got no reply. ERNW's own checker treats a visible RACE service as a sign of CVE-2025-20700. Update anyway.
- **No RACE service found.** Neither known RACE service showed up over Bluetooth LE. That is a good sign, not a clean bill of health; see the limits below.
- **Timeout, cancelled, unsupported browser, Bluetooth off.** The check did not run to the end. Nothing is known about the device.

## Limits

- Bluetooth LE GATT only. RACE also runs over Bluetooth Classic (RFCOMM), and CVE-2025-20701 is a Bluetooth Classic pairing flaw. Browsers cannot open RFCOMM connections, so neither can be checked here.
- Earbuds that only use Bluetooth Classic never appear in the browser's list, so this page cannot check them.
- False negatives happen. Some devices only expose the service in pairing mode, some may use a RACE service UUID this page does not know, and a busy device may not answer.
- A clean result is not a guarantee. For a fuller check use ERNW's [RACE Toolkit](https://github.com/auracast-research/race-toolkit) on a computer. Its `check` command also tests Bluetooth Classic.

## What it reads

- The device name, from your browser's Bluetooth chooser.
- Whether either known RACE GATT service is present (Airoha's default one or Sony's).
- If one is, the reply to one "get build version" request: a status byte and the version text.

That is all. These are shown on the page and nowhere else.

## Safety and privacy

The page only checks. It sends exactly one read-only RACE command, "get build version" (`0x1E08`), to the device you picked in your browser's own chooser, reads the reply and disconnects. It does not read memory or flash, does not ask for link keys, writes nothing to the device and contains no exploit code. It cannot scan for or reach other people's devices, because the browser only hands it the one device you chose.

There is no server, no analytics, no cookies and no local storage. The page is four static files and makes no network requests after it loads. Its content security policy forbids them, so the browser would block one. Nothing you see is sent anywhere.

## Earbud survey

A small survey of popular earbuds is planned, using only this page's single request. Its rules (own or borrowed devices only, brands told first, owners never named) are in [survey/README.md](survey/README.md).

## Testing

`node --test` runs the unit tests for the packet code in `race.js`.

`?mock=vulnerable`, `?mock=absent` (or any result name, such as `?mock=timeout`) shows a fake result for UI testing, with a yellow "mock" label on screen. `tools/fake-bluetooth.js` is a stand-in for `navigator.bluetooth` that can be injected into a headless browser to run the real check code end to end without hardware. Neither replaces a test against real earbuds.

CI runs `node --test` on every push. It cannot test Bluetooth. The tests of the Wireshark plugin next door also check that both read the same reply the same way.

## Status

Version 0.2.0. Tried once on real hardware: Chrome 159 on an Android phone, with one pair of Bluetooth headphones. The page connected, looked for both RACE services and found neither. No real device has answered the version request yet, so that part has only been tested with unit tests and the fake Bluetooth above. Until it has, treat results with care. See [CHANGELOG.md](CHANGELOG.md).

## Credit

The vulnerabilities, the RACE protocol details and the packet layout all come from ERNW's research by Dennis Heinze and Frieder Steinmetz and their RACE Toolkit. BudCheck is an independent page and is not made or endorsed by ERNW, Airoha or any headphone maker. Sources are listed in [docs/SOURCES.md](docs/SOURCES.md).

## License

MIT, see [LICENSE](LICENSE).
