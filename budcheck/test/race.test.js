import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildGetVersion, splitPackets, parseVersionReply, TYPE_RESPONSE, GET_BUILD_VERSION } from '../race.js';

// A build-version reply as race-toolkit would see it: header, status 0, then text.
const reply = (text, type = TYPE_RESPONSE) => {
  const body = new TextEncoder().encode(text);
  const len = 2 + 1 + body.length;
  return new Uint8Array([0x05, type, len & 0xff, len >> 8, 0x08, 0x1e, 0x00, ...body]);
};

test('get-version command matches race-toolkit BuildVersion().pack()', () => {
  assert.deepEqual([...buildGetVersion()], [0x05, 0x5a, 0x02, 0x00, 0x08, 0x1e]);
});

test('parses a whole reply', () => {
  const { packets, rest } = splitPackets(reply('1.2.3 build 456\0'));
  assert.equal(rest.length, 0);
  assert.deepEqual(parseVersionReply(packets[0]), { status: 0, version: '1.2.3 build 456' });
});

test('reassembles a reply split across notifications', () => {
  const full = reply('FW 9.9');
  let { packets, rest } = splitPackets(full.slice(0, 4));
  assert.equal(packets.length, 0);
  ({ packets, rest } = splitPackets(new Uint8Array([...rest, ...full.slice(4, 9)])));
  assert.equal(packets.length, 0);
  ({ packets, rest } = splitPackets(new Uint8Array([...rest, ...full.slice(9)])));
  assert.equal(parseVersionReply(packets[0]).version, 'FW 9.9');
  assert.equal(rest.length, 0);
});

test('skips an indication that arrives before the response', () => {
  const both = new Uint8Array([...reply('x', 0x5d), ...reply('real')]);
  const { packets } = splitPackets(both);
  assert.equal(packets.length, 2);
  assert.equal(parseVersionReply(packets[0]), null);
  assert.equal(parseVersionReply(packets[1]).version, 'real');
});

test('ignores replies to other commands', () => {
  const p = { type: TYPE_RESPONSE, id: GET_BUILD_VERSION + 1, payload: new Uint8Array([0]) };
  assert.equal(parseVersionReply(p), null);
});

test('drops bytes that are not a RACE frame', () => {
  const { packets, rest } = splitPackets(new Uint8Array([1, 2, 0, 0, 9, 9, 9]));
  assert.equal(packets.length, 0);
  assert.equal(rest.length, 0);
});
