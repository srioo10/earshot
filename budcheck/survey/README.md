# Earbud survey (planned)

Goal: find out how many popular earbuds still answer Airoha's RACE debug channel over Bluetooth LE without pairing,
using only BudCheck's single read-only request (get build version). Nothing else is sent.

## Rules
- Only devices the tester owns, or borrows with the owner's OK.
- One read-only request per device, from BudCheck. No memory or flash reads, no writes, no key extraction.
- Results per model are shared privately with the brand first. Public write-up only after the brand has had
  90 days, or earlier if they ship a fix. If a brand does not answer, report through CERT-In.
- The public write-up names models and firmware versions, never owners.

## What to record (results.csv, kept private until disclosure)
brand, model, firmware shown in the brand's app, date tested, phone + browser, result
(answered / service visible no reply / absent), build version string if answered, notes.
