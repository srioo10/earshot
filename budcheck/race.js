// RACE packet build/parse. Layout from ERNW race-toolkit, librace/packets.py:
// head(1) type(1) length(2, LE, counts the 2-byte command id + payload) id(2, LE) payload.

export const TYPE_COMMAND = 0x5a; // command that expects a response
export const TYPE_RESPONSE = 0x5b;
export const GET_BUILD_VERSION = 0x1e08;

// Known RACE GATT services. "tx" is written by us, "rx" notifies replies (race-toolkit constants.py).
export const SERVICES = [
  {
    name: 'Airoha',
    service: '5052494d-2dab-0341-6972-6f6861424c45',
    tx: '43484152-2dab-3241-6972-6f6861424c45',
    rx: '43484152-2dab-3141-6972-6f6861424c45',
  },
  {
    name: 'Sony',
    service: 'dc405470-a351-4a59-97d8-2e2e3b207fbb',
    tx: 'bfd869fa-a3f2-4c2f-bcff-3eb1ec80cead',
    rx: '2a6b6575-faf6-418c-923f-ccd63a56d955',
  },
];

// The only command this page ever sends: read the firmware build version.
export function buildGetVersion() {
  return new Uint8Array([0x05, TYPE_COMMAND, 0x02, 0x00, GET_BUILD_VERSION & 0xff, GET_BUILD_VERSION >> 8]);
}

// Split a byte buffer into whole RACE packets. Notifications can split one packet
// across several chunks, so leftover bytes come back as `rest` to prepend to the next chunk.
export function splitPackets(buf) {
  const packets = [];
  let i = 0;
  while (buf.length - i >= 6) {
    const length = buf[i + 2] | (buf[i + 3] << 8);
    if (length < 2) return { packets, rest: new Uint8Array(0) }; // not a RACE frame; drop it
    const end = i + 4 + length;
    if (end > buf.length) return { packets, rest: buf.slice(i) };
    packets.push({
      type: buf[i + 1],
      id: buf[i + 4] | (buf[i + 5] << 8),
      payload: buf.slice(i + 6, end),
    });
    i = end;
  }
  return { packets, rest: buf.slice(i) };
}

// Read the build-version reply: payload[0] is a status byte, the rest is text (race-toolkit decodes res[7:]).
export function parseVersionReply(packet) {
  if (packet.type !== TYPE_RESPONSE || packet.id !== GET_BUILD_VERSION) return null;
  const status = packet.payload.length ? packet.payload[0] : null;
  const text = new TextDecoder('utf-8', { fatal: false })
    .decode(packet.payload.slice(1))
    .replace(/[^\x20-\x7e]+/g, ' ')
    .trim();
  return { status, version: text };
}
