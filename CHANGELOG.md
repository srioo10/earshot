# Changelog

## Not released yet

- New name: this was race-dissector.
- BudCheck is online at srioo10.github.io/earshot, with a policy that stops the page from contacting any server.
- BudCheck moved in from its own repository, with its history. A shared test checks that both tools read the same bytes the same way.

## 0.2.0 - 2026-12-22

- Marks the commands an attacker would use (link keys, flash, memory, firmware updates) and whether the device answered them: `race.risk` and expert info.

## 0.1.0 - 2026-12-13

- First version: decodes RACE over BLE GATT (heuristic, UUID, Decode As) and RFCOMM, with reassembly of split replies and a decoded build version reply.
- Tested on synthetic captures only; no real device capture yet.
