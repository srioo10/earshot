import { SERVICES, buildGetVersion, splitPackets, parseVersionReply } from './race.js';

const CONNECT_TIMEOUT_MS = 20000;
const REPLY_TIMEOUT_MS = 8000;

const UPDATE_ADVICE = `
  <h3>What to do</h3>
  <ul>
    <li>Update the firmware with the maker's app, then run this check again.</li>
    <li>Compare the version with the maker's latest release notes. If no update is offered, ask the maker about CVE-2025-20700 to 20702.</li>
    <li>Turn the earbuds off or put them in their case when you are not using them, and unpair them from phones and laptops you no longer use.</li>
    <li>If you are a likely target for spying, wired headphones avoid the problem.</li>
  </ul>`;

// One entry per outcome. `name` and `version` slots are filled with textContent, never as HTML,
// because a device name is chosen by whoever made or renamed the device.
const RESULTS = {
  busy: { tone: 'info', title: 'Checking <span data-name></span>…', body: '<p>Connecting and asking for the firmware version. This can take up to 20 seconds.</p>' },
  answered: {
    tone: 'bad',
    title: '<span data-name></span> answered a RACE command',
    body: `<p>It reported firmware <code data-version></code>. The Airoha RACE debug protocol is reachable over Bluetooth LE.</p>
      <p>On firmware without the 2025 fixes, anyone within Bluetooth range can use this same channel without pairing to read the device's memory, take its pairing keys and pose as it to your phone. That can give them your phone number, contacts, calls and voice assistant.</p>
      <p>This page talked to it through your browser, which may have used your existing pairing. It cannot tell whether a stranger could do the same without pairing, and fixed firmware might still answer a harmless version request like this one. Treat it as a strong reason to update, not as proof of a breach.</p>${UPDATE_ADVICE}`,
  },
  silent: {
    tone: 'warn',
    title: '<span data-name></span> has a RACE service but did not answer',
    body: `<p>The RACE service is visible over Bluetooth LE, but the version request got no reply. ERNW's own checker counts a visible RACE service as a sign of CVE-2025-20700. The firmware may have locked RACE down, or the device may have been busy.</p>${UPDATE_ADVICE}`,
  },
  absent: {
    tone: 'ok',
    title: 'No RACE service found on <span data-name></span>',
    body: `<p>The device did not offer either known RACE service (Airoha's or Sony's) over Bluetooth LE. That is a good sign, but not a clean bill of health.</p>
      <ul>
        <li>RACE can also run over Bluetooth Classic (RFCOMM), which no browser can check.</li>
        <li>Some devices only show the service while in pairing mode. If yours was not, try again in pairing mode.</li>
        <li>For a full check, use ERNW's <a href="https://github.com/auracast-research/race-toolkit">RACE Toolkit</a> on a computer.</li>
      </ul>`,
  },
  unsupported: {
    tone: 'info',
    title: 'This browser cannot check Bluetooth devices',
    body: `<p>Open this page in <strong>Chrome or Edge on Android, Windows, macOS or ChromeOS</strong>.</p>
      <p>Firefox and Safari do not support Web Bluetooth, and no browser on iPhone or iPad does. On Linux, Chrome needs <code>chrome://flags/#enable-experimental-web-platform-features</code> turned on. The page must also be opened over https.</p>`,
  },
  off: { tone: 'info', title: 'Bluetooth is not available', body: '<p>Turn Bluetooth on, check that this browser is allowed to use it, and try again.</p>' },
  cancelled: {
    tone: 'info',
    title: 'No device picked',
    body: '<p>The check needs you to pick your earbuds in the browser list. If they were not in the list, disconnect them from this phone or computer, put them in pairing mode, keep them close and try again.</p><p>Some earbuds only use Bluetooth Classic. Those never show up in this list, and this page cannot check them.</p>',
  },
  timeout: {
    tone: 'warn',
    title: 'Could not reach <span data-name></span> in time',
    body: '<p>Put the device in pairing mode, close the maker\'s app on this phone or computer, keep it close and try again. No result is not the same as a safe result.</p>',
  },
  error: { tone: 'warn', title: 'Something went wrong', body: '<p>The browser reported: <code data-version></code>. Try again with the device in pairing mode.</p>' },
};

const button = document.getElementById('check');
const out = document.getElementById('result');
const mock = new URLSearchParams(location.search).get('mock');

function show(state, name = 'Your device', detail = '') {
  const r = RESULTS[state];
  out.hidden = false;
  out.className = `result ${r.tone}`;
  out.innerHTML = `${mock ? '<p class="mock">Mock result, not a real check</p>' : ''}<h3>${r.title}</h3>${r.body}`;
  out.querySelectorAll('[data-name]').forEach((el) => (el.textContent = name));
  out.querySelectorAll('[data-version]').forEach((el) => (el.textContent = detail));
}

const timeout = (promise, ms) =>
  Promise.race([promise, new Promise((_, reject) => setTimeout(() => reject(new Error('timeout')), ms))]);

// Resolves with the first build-version reply on the RX characteristic.
const waitForVersion = (rx) =>
  new Promise((resolve) => {
    let buf = new Uint8Array(0);
    rx.addEventListener('characteristicvaluechanged', (e) => {
      const v = e.target.value;
      const { packets, rest } = splitPackets(new Uint8Array([...buf, ...new Uint8Array(v.buffer, v.byteOffset, v.byteLength)]));
      buf = rest;
      for (const p of packets) {
        const reply = parseVersionReply(p);
        if (reply) resolve(reply);
      }
    });
  });

async function probe(device) {
  const server = await device.gatt.connect();
  for (const s of SERVICES) {
    const service = await server.getPrimaryService(s.service).catch((e) => {
      if (e.name === 'NotFoundError') return null;
      throw e; // a dropped connection must not look like "no RACE service"
    });
    if (!service) continue;
    try {
      const [tx, rx] = await Promise.all([service.getCharacteristic(s.tx), service.getCharacteristic(s.rx)]);
      const reply = waitForVersion(rx);
      await rx.startNotifications();
      const cmd = buildGetVersion(); // the only write this page makes
      await (tx.properties.write ? tx.writeValueWithResponse(cmd) : tx.writeValueWithoutResponse(cmd));
      const { version } = await timeout(reply, REPLY_TIMEOUT_MS);
      return ['answered', version || '(empty)'];
    } catch {
      return ['silent'];
    }
  }
  return ['absent'];
}

async function check() {
  const bt = navigator.bluetooth;
  if (!bt || !isSecureContext) return show('unsupported');
  if (!(await bt.getAvailability())) return show('off');
  let device;
  try {
    device = await bt.requestDevice({ acceptAllDevices: true, optionalServices: SERVICES.map((s) => s.service) });
  } catch (e) {
    return e.name === 'NotFoundError' ? show('cancelled') : show('error', undefined, e.message);
  }
  const name = device.name || 'Your device';
  show('busy', name);
  try {
    const [state, detail] = await timeout(probe(device), CONNECT_TIMEOUT_MS);
    show(state, name, detail);
  } catch (e) {
    e.message === 'timeout' ? show('timeout', name) : show('error', name, e.message);
  } finally {
    device.gatt.disconnect(); // also aborts a connect that is still pending
  }
}

// UI testing only: ?mock=answered (or vulnerable), ?mock=absent, or any other state name.
function mockCheck() {
  if (mock !== 'vulnerable' && mock !== 'answered') return RESULTS[mock] ? show(mock, 'Mock Buds') : show('error', 'Mock Buds', `unknown mock "${mock}"`);
  const text = new TextEncoder().encode('MOCK_FW_1.0.0');
  const len = 3 + text.length;
  const { packets } = splitPackets(new Uint8Array([0x05, 0x5b, len, 0, 0x08, 0x1e, 0, ...text]));
  show('answered', 'Mock Buds', parseVersionReply(packets[0]).version);
}

async function onClick() {
  button.disabled = true;
  try {
    await (mock ? mockCheck() : check());
  } finally {
    button.disabled = false;
    out.focus(); // move screen readers and keyboard users to the result
  }
}

if (mock) {
  document.getElementById('mock-banner').hidden = false;
  document.title = `[MOCK] ${document.title}`;
} else if (!navigator.bluetooth || !isSecureContext) {
  show('unsupported');
  button.disabled = true;
}
button.addEventListener('click', onClick);
