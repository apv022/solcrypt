// A fake SolCrypt app behind a fake Sol bridge, for the UI tests in ui/test (app.html). It
// answers solcrypt.* action calls the way design/DESIGN.md says (locked → 403 "locked", list rows
// without secrets, get with them), pushes /lockstate like lockstate.go, and records clipboard
// writes. Everything in it is synthetic: no real vault, no real secrets.
//
// hold(action) delays the answers of that action: each answer is computed when the call
// arrives (as the real app would, before a lock that comes later) and delivered on release().
// That is how the tests put an answer "on its way" while the vault locks.

const SYNTH = [
  { id: 'a1', type: 'login', name: 'Alpha example', user: 'alpha-user', pass: 'synthetic-alpha-pass', urls: ['https://alpha.example'], totp: 'JBSWY3DPEHPK3PXP' },
  { id: 'b2', type: 'login', name: 'Bravo example', user: 'bravo-user', pass: 'synthetic-bravo-pass', urls: ['https://bravo.example'] },
  { id: 'c3', type: 'note', name: 'Charlie note', notes: 'synthetic note body' },
  { id: 'd4', type: 'card', name: 'Delta card', holder: 'Sample Holder', number: '4111111111111111', exp: '12/30', cvv: '123' },
];

export const PASSWORD = 'synthetic master password';

/** Installs the fake into `win` (the fixture page's window) and returns its controls. */
export function install(win) {
  const realFetch = win.fetch.bind(win);
  let locked = true;
  const identities = [];
  let now = 1765000000000;
  const items = new Map(SYNTH.map((it) => [it.id, { fav: false, folder: '', tags: [], fields: [], notes: '', created: now, updated: now, trashed: 0, ...it }]));
  const held = new Map();   // action → [deliver()]
  const holding = new Set();
  const calls = [];         // action names only (never arguments: they may hold secrets)
  const extension = { version: '1.2.3', data: 'YWJj', sha256: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad' };
  const clip = [];          // clipboard writes
  const streams = [];       // FakeES instances

  const row = (it) => ({ id: it.id, type: it.type, name: it.name, user: it.user || '', urls: it.urls || [], folder: it.folder, fav: it.fav, tags: it.tags, has_totp: !!it.totp, updated: it.updated, trashed: it.trashed });
  const live = () => [...items.values()].filter((it) => !it.trashed);
  const status = () => ({ initialized: true, locked, items: locked ? 0 : live().length, trash: locked ? 0 : items.size - live().length, orphaned: 0, orphaned_keyrings: [], auto_lock: 15, clip_clear: 30, kdf_iter: 600000, locks_in: locked ? 0 : 900 });
  const err = (status, code, message) => ({ status, body: { error: { code, message } } });
  const VAULT = new Set(['list', 'get', 'totp', 'update', 'trash', 'restore', 'purge', 'health', 'folders', 'add', 'settings']);

  function answer(action, a = {}) {
    const name = action.replace(/^solcrypt\./, '');
    if (name === 'nostr' && locked) return err(403, 'locked', 'locked');
    if (name === 'nostr' && a.op === 'identities') return { status: 200, body: identities };
    if (name === 'nostr' && a.op === 'create' && a.password === PASSWORD) {
      identities.push({Hex:'abcd', Npub:'npub1fixture'});
      return { status: 200, body: { Hex: 'abcd' } };
    }
    if (name === 'nostr' && a.op === 'review') return { status: 200, body: { Keys: [{ Hex: 'abcd', Npub: 'npub1fixture' }] } };
    if (name === 'browser_extension') return { status: 200, body: extension };
    if (name === 'status') return { status: 200, body: status() };
    if (name === 'unlock') {
      if (a.password !== PASSWORD) return err(401, 'unauthorized', 'wrong password');
      setLocked(false); return { status: 200, body: { ok: true } };
    }
    if (name === 'lock') { setLocked(true); return { status: 200, body: { ok: true } }; }
    if (name === 'export') return { status: 200, body: { data: '{}', filename: 'synthetic.json' } };
    if (name === 'generate') return { status: 200, body: { password: 'synthetic-generated', entropy_bits: 90 } };
    if (VAULT.has(name) && locked) return err(403, 'forbidden', 'locked');
    const it = a.id ? items.get(a.id) : null;
    switch (name) {
      case 'list': return { status: 200, body: [...items.values()].filter((x) => !!x.trashed === !!a.trash).map(row) };
      case 'get': return it ? { status: 200, body: structuredClone(it) } : err(404, 'not_found', 'no such item');
      case 'totp': return it?.totp ? { status: 200, body: { code: '246810', period: 30, remaining: 25, digits: 6 } } : err(404, 'not_found', 'no code');
      case 'update': {
        if (!it) return err(404, 'not_found', 'no such item');
        for (const [k, v] of Object.entries(a)) if (k !== 'id') it[k] = v;
        it.updated = ++now; emit(); return { status: 200, body: { id: it.id } };
      }
      case 'trash': case 'restore': {
        let n = 0;
        for (const id of a.ids || []) { const x = items.get(id); if (x) { x.trashed = name === 'trash' ? ++now : 0; x.updated = ++now; n++; } }
        emit(); return { status: 200, body: { [name === 'trash' ? 'trashed' : 'restored']: n } };
      }
      case 'purge': {
        let n = 0;
        for (const id of a.all_trash ? [...items.keys()] : a.ids || []) if (items.get(id)?.trashed) { items.delete(id); n++; }
        emit(); return { status: 200, body: { purged: n } };
      }
      case 'health': return { status: 200, body: { weak: [], reused: [], old: [], score: 100 } };
      case 'folders': return { status: 200, body: [] };
      default: return err(501, 'not_implemented', name);
    }
  }

  function setLocked(v) {
    if (locked === v) return;
    locked = v;
    for (const s of streams) if (s.url.endsWith('/lockstate')) s.send('message', { locked, locks_in: locked ? 0 : 900 });
  }
  function emit() { for (const s of streams) if (s.url.includes('/v1/events')) s.send('entry', { feed: 'vault' }); }

  win.fetch = (url, opts = {}) => {
    const u = String(url);
    if (!u.startsWith('/_sol/')) return realFetch(url, opts);
    if (u !== '/_sol/v1/actions/call') return Promise.resolve(new win.Response('{}', { status: 404 }));
    const body = JSON.parse(opts.body || '{}');
    const name = body.action.replace(/^solcrypt\./, '');
    calls.push(name);
    const out = answer(body.action, body.args || {});
    const deliver = () => new win.Response(JSON.stringify(out.body), { status: out.status, headers: { 'Content-Type': 'application/json' } });
    if (!holding.has(name)) return Promise.resolve(deliver());
    return new Promise((resolve) => { if (!held.has(name)) held.set(name, []); held.get(name).push(() => resolve(deliver())); });
  };

  class FakeES {
    constructor(url) {
      this.url = String(url); this.readyState = 1; this.listeners = {};
      streams.push(this);
      if (this.url.endsWith('/lockstate')) setTimeout(() => this.send('message', { locked, locks_in: locked ? 0 : 900 }), 0);
    }
    addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
    send(type, obj) {
      const e = { data: JSON.stringify(obj), lastEventId: '' };
      if (type === 'message') this.onmessage?.(e);
      for (const fn of this.listeners[type] || []) fn(e);
    }
    close() { this.readyState = 2; const i = streams.indexOf(this); if (i >= 0) streams.splice(i, 1); }
  }
  win.EventSource = FakeES;

  Object.defineProperty(win.navigator, 'clipboard', {
    configurable: true,
    value: { writeText: async (t) => { clip.push(String(t)); }, readText: async () => clip[clip.length - 1] || '' },
  });

  return {
    calls, clip, extension,
    get locked() { return locked; },
    /** The vault locks in the app (auto-lock, another client): /lockstate says so. */
    lock() { setLocked(true); },
    /** Delays the answers of `action` until release(action). */
    hold(action) { holding.add(action); },
    /** Delivers every held answer of `action` and stops holding it. */
    release(action) { holding.delete(action); for (const d of held.get(action) || []) d(); held.delete(action); },
    pending(action) { return (held.get(action) || []).length; },
    /** Another device deleted an item: it disappears and the events stream says something changed. */
    removeRemote(id) { items.delete(id); emit(); },
    item(id) { return items.get(id); },
  };
}
