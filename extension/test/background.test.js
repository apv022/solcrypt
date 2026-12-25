// The background's rules, run against a made-up browser and vault: which frames may be filled,
// what a content script can and cannot get, and what happens to a submitted login.
import { test, assert } from './testing.js';

const HTTPS = '0000000000000001', HTTP = '0000000000000002';
const EXT = 'chrome-extension://solcrypt/';
const event = () => { const l = []; return { addListener: (f) => l.push(f), fire: (...a) => l.map((f) => f(...a)) }; };

/** Every call to the vault, and every message to a tab, since the last reset(). */
const vault = [], sent = [];
let toFrame = () => ({}); // answers a message to a tab, as the content script there would
const alarms = new Map(), session = new Map();
let tabUrl = 'https://bank.com/';

const items = {
  [HTTPS]: { id: HTTPS, name: 'Bank', user: 'me', pass: 'right', scheme: 'https' },
  [HTTP]: { id: HTTP, name: 'Router', user: 'admin', pass: 'router', scheme: 'http' },
};

/** As solcrypt.match and solcrypt.fill answer for bank.com. */
function answer(action, args) {
  vault.push({ action, args });
  const plain = String(args.url).startsWith('http:');
  if (action === 'solcrypt.match') {
    return { ok: true, result: Object.values(items).map(({ id, name, user, scheme }) => ({ id, name, user, ...(plain && scheme === 'https' ? { insecure: true } : {}) })) };
  }
  if (action === 'solcrypt.fill') {
    const it = items[args.id];
    if (plain && it.scheme === 'https' && args.allow_insecure !== true) return { ok: false, error: { code: 'forbidden', message: 'insecure page' } };
    return { ok: true, result: { user: it.user, pass: it.pass } };
  }
  return { ok: true, result: {} };
}

const messages = event(), alarm = event();
globalThis.chrome = {
  runtime: {
    id: 'solcrypt', getURL: (p) => EXT + p, onMessage: messages, onConnect:event(), onInstalled: event(), lastError: null,
    connectNative() {
      const onMessage = event();
      return {
        onMessage, onDisconnect: event(), disconnect() {},
        postMessage: ({ id, action, args }) => queueMicrotask(() => onMessage.fire({ id, ...answer(action, args) })),
      };
    },
  },
  windows: { get: async () => ({focused:true}) },
  tabs: {
    onUpdated: event(),
    onRemoved: event(), get: async (id) => ({ id, active: true, url: tabUrl }), query: async () => [],
    sendMessage: async (tab, m, { frameId }) => { sent.push({ tab, frameId, m }); return toFrame(m, frameId); },
  },
  action: { setBadgeText: async () => {}, setBadgeBackgroundColor() {}, openPopup: async () => {} },
  storage: { session: {
    set: async (o) => { for (const [k, v] of Object.entries(o)) session.set(k, v); },
    get: async (k) => Object.fromEntries([].concat(k).map(key => [key, session.get(key)])),
    remove: async (k) => { session.delete(k); },
  } },
  alarms: { onAlarm: alarm, create: async (n, a) => { alarms.set(n, a); }, clear: async (n) => alarms.delete(n) },
  contextMenus: { onClicked: event(), create() {}, removeAll() {} },
  commands: { onCommand: event() },
};
await import('../background.js');

const reset = () => { vault.length = sent.length = 0; toFrame = () => ({}); };
const send = (m, sender) => new Promise((done) => messages.fire(m, { id: 'solcrypt', ...sender }, done));
const frame = (url, more = {}) => ({ tab: { id: 7, active:true, url: tabUrl }, frameId: 0, url, origin: new URL(url).origin, ...more });
const popup = { url: EXT + 'popup/popup.html' };
const settle = () => new Promise((r) => setTimeout(r, 20));

test('background: fills the top frame and frames of its site, never a sandboxed one', async () => {
  reset();
  tabUrl = 'https://bank.com/';
  const fill = { type: 'cs.fill', id: HTTPS };
  assert.equal((await send(fill, frame('https://bank.com/'))).pass, 'right');
  assert.equal((await send(fill, frame('https://login.bank.com/', { frameId: 3 }))).pass, 'right');
  for (const s of [frame('https://evil.com/', { frameId: 3 }), frame('https://bank.com/', { frameId: 3, origin: 'null' }), frame('https://bank.com/', { origin: 'null' })]) {
    for (const m of [fill, { type: 'cs.matches' }]) assert.equal((await send(m, s)).error?.code, 'forbidden', JSON.stringify(s));
  }
  // A sandboxed frame that says it has a login is not picked either.
  await send({ type: 'cs.state', login: true, focused: true }, frame('https://bank.com/', { frameId: 3, origin: 'null' }));
  await send({ type: 'ext.fillTab', tabId: 7, id: HTTPS }, popup);
  assert.equal(sent.at(-1).frameId, 0);
});

test('background: only the popup can confirm an insecure fill, once, for one frame', async () => {
  reset();
  tabUrl = 'http://bank.com/';
  const here = frame('http://bank.com/'), fill = { type: 'cs.fill', id: HTTPS };
  assert.equal((await send(fill, here)).error?.message, 'insecure page');
  assert.equal((await send({ ...fill, allowInsecure: true }, here)).error?.code, 'bad_request', 'a frame cannot say it is confirmed');
  toFrame = async (m) => (m.type === 'bg.fill' ? { filled: ['pass'], got: await send({ type: 'cs.fill', id: m.id }, here) } : {});
  assert.equal((await send({ type: 'ext.fillTab', tabId: 7, id: HTTPS }, popup)).got.error?.message, 'insecure page', 'not confirmed');
  assert.equal((await send({ type: 'ext.fillTab', tabId: 7, id: HTTPS, allowInsecure: true }, popup)).got.pass, 'right');
  assert.equal((await send(fill, here)).error?.message, 'insecure page', 'good once');
  toFrame = async (m) => ({ got: await send({ type: 'cs.fill', id: m.id }, frame('http://bank.com/other')) });
  assert.equal((await send({ type: 'ext.fillTab', tabId: 7, id: HTTPS, allowInsecure: true }, popup)).got.error?.message, 'insecure page', 'another page');
});

test('background: a submitted login', async () => {
  const submit = async (url, user, pass) => {
    reset();
    tabUrl = url;
    await send({ type: 'cs.submitted', user, pass }, frame(url));
    await settle();
    return sent.find((s) => s.m.type === 'bg.showSave')?.m.save;
  };
  assert.equal(await submit('https://bank.com/', 'me', 'right'), undefined, 'already saved');
  assert.equal((await submit('https://bank.com/', 'me', 'other')).update, true);
  assert.equal((await submit('https://bank.com/', 'new', 'x')).update, false);
  // On the http page a password for the https login gets one answer, right or wrong, and the
  // vault is not asked for the login.
  for (const pass of ['right', 'wrong']) {
    assert.equal(await submit('http://bank.com/', 'me', pass), undefined, pass);
    assert.equal(vault.some((c) => c.action === 'solcrypt.fill'), false);
  }
  assert.equal((await submit('http://bank.com/', 'admin', 'other')).update, true, 'a login saved for http');
});

test('background: a login nobody answered about is forgotten', async () => {
  reset();
  tabUrl = 'https://bank.com/';
  await send({ type: 'cs.submitted', user: 'new', pass: 'typed' }, frame('https://bank.com/'));
  await settle();
  assert.ok(session.has('save:7') && alarms.has('save:7'));
  assert.ok(alarms.get('save:7').when <= Date.now() + 5 * 60 * 1000);
  alarm.fire({ name: 'save:7' });
  await settle();
  assert.equal(session.has('save:7'), false);
  assert.equal((await send({ type: 'cs.pendingSave' }, frame('https://bank.com/'))).save, null);
});

test('background: a generated password says which page it is for', async () => {
  reset();
  tabUrl = 'https://bank.com/signup';
  toFrame = () => ({ filled: true });
  await send({ type: 'ext.fillGenerated', tabId: 7, password: 'made up' }, popup);
  assert.equal(sent.at(-1).m.url, 'https://bank.com/signup');
});

test('NIP-07 accepts only a browser-bound top HTTPS origin and four methods', async () => {
  reset();
  tabUrl = 'https://bank.com/path';
  const request = { type: 'cs.nostr', method: 'get_public_key', id: 'a'.repeat(32), event: '' };
  for (const sender of [frame(tabUrl, { frameId: 1 }), frame(tabUrl, { origin: 'null' }),
    frame('https://elsewhere.example/'), frame('http://bank.com/')]) {
    assert.equal((await send(request, sender)).ok, false);
  }
  for (const extra of [{ origin: 'https://bank.com' }, { method: 'nip04_decrypt' },
    { method: 'export' }, { event: 'x'.repeat(90001) }, { peer: 'x'.repeat(65) }, { peer: 1 }]) {
    assert.equal((await send({ ...request, ...extra }, frame(tabUrl))).ok, false);
  }
  assert.equal(vault.length, 0);
  assert.equal((await send(request, frame(tabUrl))).ok, true);
  assert.equal(vault[0].args.popup, true);
  assert.equal(vault[0].args.v, 2);
  assert.equal(vault[0].args.origin, 'https://bank.com');
  assert.equal(vault[0].action, 'solcrypt.nostr_request');
});
