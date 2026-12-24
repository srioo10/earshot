// Used by tests/run_tests.sh: reads captured bytes with the page's code and prints what it makes of them.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { SERVICES, buildGetVersion, splitPackets, parseVersionReply } from '../race.js';

const [lua, values] = process.argv.slice(2).map((f) => readFileSync(f, 'utf8'));
const [command, ...parts] = values.trim().split('\n').map((h) => Buffer.from(h.replaceAll(':', ''), 'hex'));

assert.deepEqual([...buildGetVersion()], [...command], 'the page asks for the version in other bytes than the capture');
for (const s of SERVICES) for (const id of [s.tx, s.rx]) assert.ok(lua.includes(id), `race.lua does not know ${id}`);

const { packets, rest } = splitPackets(new Uint8Array(Buffer.concat(parts)));
assert.equal(packets.length, 1);
assert.equal(rest.length, 0);
const { status, version } = parseVersionReply(packets[0]);
// The page shows one line of text. Cut it where the plugin has its fields: chip, SDK, date.
const [, soc, sdk, date] = version.match(/^(\S+) (\S+) (.+)$/);
console.log([`0x${status.toString(16).padStart(2, '0')}`, soc, sdk, date].join('|'));
