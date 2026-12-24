# Changelog

## 0.2.0 (2026-12-17)

First run on real headphones, from Chrome on Android. They had no RACE service, so a real reply is still untested.

- Fixed: a connection that dropped during the check was shown as "No RACE service found". It now shows an error and asks you to try again.
- The "no device picked" message now says that earbuds using only Bluetooth Classic never appear in the list.

## 0.1.0 (2026-12-13)

First release. The page checks one Bluetooth LE device for the two known Airoha RACE GATT services and sends one "get build version" request. Unit tests for the packet code, a mock mode and a fake Web Bluetooth for headless runs. Not yet tested on real earbuds.
