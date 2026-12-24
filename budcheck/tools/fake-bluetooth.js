// Fake Web Bluetooth for headless UI runs. Inject as an init script before page load, then open
// index.html?fake=answer|silent|absent|drop|cancel|off|hang. The page never loads this file itself.
(() => {
  const mode = new URLSearchParams(location.search).get('fake');
  window.__writes = [];
  const reply = (() => { const t = new TextEncoder().encode('FAKE_FW 2.4.1\0'); const n = 3 + t.length; return new Uint8Array([5, 0x5b, n, 0, 8, 0x1e, 0, ...t]); })();
  const rx = { listeners: [], addEventListener(_, f) { this.listeners.push(f); }, async startNotifications() {},
    emit(bytes) { const value = new DataView(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength)); this.listeners.forEach(f => f({ target: { value } })); } };
  const tx = { properties: { write: true }, async writeValueWithResponse(b) { __writes.push([...b]);
    if (mode === 'answer') { rx.emit(new Uint8Array([5, 0x5d, 3, 0, 8, 0x1e, 0])); rx.emit(reply.slice(0, 5)); setTimeout(() => rx.emit(reply.slice(5)), 50); } } };
  const service = { async getCharacteristic(u) { return u.includes('3241') ? tx : rx; } };
  const server = { async getPrimaryService(u) { if (mode === 'drop') throw new DOMException('GATT Server is disconnected.', 'NetworkError'); if (mode !== 'absent' && u.startsWith('5052494d')) return service; throw new DOMException('no', 'NotFoundError'); } };
  const device = { name: '<img src=x onerror=alert(1)>Buds', gatt: { connected: false, async connect() { if (mode === 'hang') return new Promise(() => {}); this.connected = true; return server; }, disconnect() { this.connected = false; window.__disconnected = true; } } };
  Object.defineProperty(navigator, 'bluetooth', { value: { getAvailability: async () => mode !== 'off',
    requestDevice: async (o) => { window.__opts = o; if (mode === 'cancel') throw new DOMException('User cancelled the requestDevice() chooser.', 'NotFoundError'); return device; } } });
})();
