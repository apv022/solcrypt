// The line of Nostr requests, against a made-up browser and vault. What a real one does is in scripts/browser.
import { test, assert } from './testing.js';
import { createSigner, LIMITS } from '../lib/signer.js';

const event = () => { const l = []; return { addListener: (f) => l.push(f), fire: (...a) => l.forEach((f) => f(...a)) }; };
const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });
const KEY = 'ab'.repeat(32), SITE = 'https://shop.example';
const REVIEW = 'chrome-extension://solcrypt/popup/approval.html';

/** A browser with one page in tab 1 and a person who answers with `person(question)`. */
function world({ person = () => 'yes', limits = {}, vault = {} } = {}) {
  const w = { calls: [], shown: [], windows: new Set(), store: {}, front: true, focused: true, url: SITE + '/', shared: false, locked: false, nextWindow: 100, open: null, most: 0 };
  const runtime = { id: 'solcrypt', getURL: (p) => 'chrome-extension://solcrypt/' + p, onConnect: event(), lastError: null, getManifest: () => ({ version: '0' }) };
  const close = (id) => { if (w.windows.delete(id)) { const p = w.open; w.open = null; p?.left.fire(); w.chrome.tabs.onRemoved.fire(id + 1); } };
  w.chrome = {
    runtime,
    storage: { session: { get: async (k) => ({ [k]: w.store[k] }), set: async (o) => { Object.assign(w.store, structuredClone(o)); } }, local: { get: async () => ({ passwordEveryTime: true }) } },
    windows: {
      get: async (id) => ({ focused: id >= 100 || w.focused }),
      create: async () => { const id = w.nextWindow; w.nextWindow += 10; w.windows.add(id); w.most = Math.max(w.most, w.windows.size); return { id, tabs: [{ id: id + 1 }] }; },
      remove: async (id) => close(id),
    },
    tabs: {
      onUpdated: event(), onRemoved: event(),
      get: async (id) => { if (w.gone) throw Error(); return { id, windowId: 1, active: w.front, url: w.url }; },
      connect: () => {
        const p = w.page = { onDisconnect: event(), onMessage: event(), disconnect() {} };
        setTimeout(() => p.onMessage.fire({ ids: w.ids }));
        return p;
      },
      update: async (tabId) => { // the approval page loads
        const old = w.open;
        old?.left.fire();
        const left = event(), told = event();
        const port = { name: 'nostr-review', sender: { id: 'solcrypt', url: REVIEW, frameId: 0, tab: { id: tabId, windowId: tabId - 1 } },
          onDisconnect: left, onMessage: told, disconnect() {},
          postMessage: (m) => { if (!m.done) { w.shown.push(m); Promise.resolve(person(m, w)).then((a) => { if (a === 'no') close(tabId - 1); else if (a) told.fire({ key: KEY, password: 'pw', ...(a === 'yes' ? {} : a) }); }); } } };
        w.open = { left };
        setTimeout(() => runtime.onConnect.fire(port));
      },
    },
  };
  let ticket = 0, pending = null;
  const call = async (action, a) => {
    w.calls.push([action, a]);
    if (action === 'solcrypt.nostr_decision') {
      if (pending?.token !== a.token) throw Object.assign(Error('denied'), { code: 'forbidden' });
      const p = pending;
      pending = null;
      if (a.op === 'deny') return true;
      if (a.grant === 'share') w.shared = true;
      return p.method === 'get_public_key' ? KEY : { ...JSON.parse(p.event), sig: 'sig' + p.token };
    }
    if (w.locked) throw Object.assign(Error('locked'), { code: 'forbidden' });
    if (vault[a.method]) return vault[a.method](a, w);
    if (a.method === 'get_public_key' && w.shared) return { V: 2, ID: a.id, Answer: KEY };
    if (pending) throw Object.assign(Error('nostr_busy'), { code: 'forbidden' });
    pending = { token: 't' + (++ticket), method: a.method, event: a.event };
    return { V: 2, Keys: [{ Hex: KEY }], Pending: { Token: pending.token, Client: a.origin, Method: a.method, Event: a.event ? JSON.parse(a.event) : null } };
  };
  const real = globalThis.chrome;
  globalThis.chrome = w.chrome;
  w.end = () => { globalThis.chrome = real; };
  w.signer = createSigner({ call, isLocked: (e) => e.message === 'locked', limits: { ...LIMITS, rest: 20, linger: 20, focus: 60, ...limits } });
  let n = 0;
  w.ids = [];
  w.ask = (method, body = '', origin = SITE, doc = 'doc1') => {
    const id = String(++n).padStart(32, '0');
    w.ids.push(id);
    return w.signer.request({ method, id, event: body && JSON.stringify(body), peer: '' }, { id: 1, active: w.front, incognito: false }, origin, doc);
  };
  w.count = (action) => w.calls.filter(([x]) => x === action).length;
  return w;
}
const signed = (kind, content = '') => ({ kind, created_at: 1, tags: [], content });
async function within(w, fn) { try { await fn(w); } finally { await sleep(40); w.end(); } }

test('signer: who are you, sold, who are you, delete: one window, one question for each signature', () => within(world({ person: (m) => (m.method === 'get_public_key' ? { grant: 'share' } : 'yes') }), async (w) => {
  assert.equal((await w.ask('get_public_key')).result, KEY);
  for (const kind of [30402, 5]) {
    assert.equal((await w.ask('get_public_key')).result, KEY);
    assert.equal((await w.ask('sign_event', signed(kind))).result.kind, kind);
  }
  assert.deepEqual(w.shown.map((m) => m.event?.kind ?? 'key'), ['key', 30402, 5]);
  assert.equal(w.nextWindow, 110, 'one window for all of it');
  await sleep(60);
  assert.equal(w.windows.size, 0, 'and it closes');
}));

test('signer: requests at the same time wait their turn, and each gets its own answer', () => within(world(), async (w) => {
  const all = await Promise.all(['a', 'b', 'c', 'd'].map((c) => w.ask('sign_event', signed(1, c))));
  assert.deepEqual(all.map((r) => r.result.content), ['a', 'b', 'c', 'd']);
  assert.equal(w.most, 1);
  assert.deepEqual(w.shown.map((m) => m.more), [3, 2, 1, 0]);
}));

test('signer: a repeat joins the question that is open, and a new one after it asks again', () => within(world(), async (w) => {
  const [a, b] = await Promise.all([w.ask('sign_event', signed(1)), w.ask('sign_event', signed(1))]);
  assert.equal(a.result.sig, b.result.sig);
  assert.equal(w.shown.length, 1);
  await w.ask('sign_event', signed(1));
  assert.equal(w.shown.length, 2);
  await Promise.all([w.ask('sign_event', signed(1)), w.ask('sign_event', signed(1), 'https://other.example', 'doc2').catch(() => {})]);
  assert.equal(w.shown.length, 3, 'never shared between sites (the other isn’t in the tab, so it gets nothing)');
}));

test('signer: a no ends what that page has waiting, and three make the site wait. A yes starts the count again', () => within(world({ person: (m, w) => w.say }), async (w) => {
  w.say = 'no';
  assert.deepEqual((await Promise.all([1, 7, 0].map((k) => w.ask('sign_event', signed(k))))).map((r) => r.why), ['denied', 'denied', 'denied']);
  assert.equal(w.shown.length, 1);
  assert.equal(w.count('solcrypt.nostr_decision'), 1, 'the vault was told');
  await w.ask('get_public_key');
  w.say = 'yes';
  assert.ok((await w.ask('get_public_key')).result);
  await sleep(10);
  w.say = 'no';
  for (let i = 0; i < 3; i++) assert.equal((await w.ask('get_public_key')).why, 'denied');
  const before = w.calls.length;
  assert.equal((await w.ask('get_public_key')).why, 'busy');
  assert.equal(w.calls.length, before, 'the vault wasn’t asked');
  w.url = 'https://other.example/';
  w.say = 'yes';
  assert.ok((await w.ask('get_public_key', '', 'https://other.example', 'doc2')).result, 'another site is served');
}));

test('signer: a page can only have so many waiting', () => within(world({ limits: { perPage: 3 } }), async (w) => {
  const all = await Promise.all([1, 2, 3, 4, 5].map((i) => w.ask('sign_event', signed(1, String(i)))));
  assert.deepEqual(all.map((r) => r.why || 'yes'), ['yes', 'yes', 'yes', 'busy', 'busy']);
}));

test('signer: requests that need no question are slowed down, not refused', () => within(world({ limits: { burst: 3, perSecond: 50 } }), async (w) => {
  w.shared = true;
  const t = Date.now();
  for (let i = 0; i < 10; i++) assert.equal((await w.ask('get_public_key')).result, KEY);
  assert.ok(Date.now() - t >= 100, 'too fast');
  assert.equal(w.shown.length, 0);
}));

test('signer: leaving the page, another tab in front, or a lock ends it', () => within(world({ person: (m, w) => w.during?.() }), async (w) => {
  w.during = () => { w.page.onDisconnect.fire(); };
  assert.equal((await w.ask('sign_event', signed(1))).why, 'unavailable');
  assert.equal(w.count('solcrypt.nostr_decision'), 1, 'and the ticket is dropped');
  w.during = () => { w.url = 'https://evil.example/'; return 'yes'; };
  assert.equal((await w.ask('sign_event', signed(1))).result, null);
  w.url = SITE + '/';
  w.during = () => { w.front = false; return 'yes'; };
  assert.equal((await w.ask('sign_event', signed(1))).result, null);
  assert.equal((await w.ask('sign_event', signed(1))).why, 'away');
  w.front = true;
  w.focused = false;
  assert.equal((await w.ask('sign_event', signed(1))).why, 'away', 'the browser isn’t the window in use');
  w.focused = true;
  w.locked = true;
  assert.equal((await w.ask('get_public_key')).why, 'unavailable', 'the site isn’t told it is locked');
  await sleep(5);
  assert.equal(w.store.nostrLast.code, 'locked', 'the person is');
}));

test('signer: a question nobody answers goes away', () => within(world({ person: () => null, limits: { answer: 50 } }), async (w) => {
  assert.equal((await w.ask('sign_event', signed(1))).why, 'expired');
  assert.equal(w.windows.size, 0);
}));

test('signer: an answer from the vault for another request, or a permission the question didn’t offer, counts for nothing', () => within(world({
  person: () => ({ grant: 'read' }), vault: { nip44_decrypt: () => ({ V: 2, ID: 'f'.repeat(32), Answer: 'x' }) } }), async (w) => {
  assert.equal((await w.ask('nip44_decrypt')).result, null);
  await w.ask('get_public_key');
  assert.equal(w.calls.at(-1)[1].grant, undefined);
}));
