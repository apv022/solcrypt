// Nostr requests from websites (NIP-07), one at a time. Used by the background only.
//
// A website's one action is often several requests: Freeman's Take down asks who you are, marks the listing sold,
// asks again and deletes it. So requests wait in line here and each gets its own question. What a person answers is
// decided by the vault, which checks everything again (nostr_browser.go).
//
// Rules this file keeps (design/DESIGN.md "Several requests in a row"):
//   - a request belongs to one document in one tab. If that page goes away, so do its requests, and an answer goes only
//     to the document that asked;
//   - only the tab in front is served, and nothing opens a window behind the person's back;
//   - the same request twice gets one question and one answer;
//   - one no ends everything that page still has waiting;
//   - a yes never uses up the limits. Three noes in two minutes with no yes between them do, and the website has to wait.
const REVIEW = 'popup/approval.html';
const MANAGED = 'chrome-extension://nophamhaahdfdhocbagichcklnlnngdi/';
export const LIMITS = Object.freeze({
  perPage: 16,          // requests one page may have waiting
  line: 150_000,        // how long one may wait for its turn
  answer: 60_000,       // how long a question stays open. The vault's own limit is the same
  windows: 40,          // questions one website may put in a minute, however they were answered
  refusals: 3, refusalTime: 120_000,
  rest: 1500,           // after a no, before the next question
  burst: 30, perSecond: 2, // requests that need no question
  focus: 4000,          // for the browser to get the focus back after a window closes
  follow: 15_000,       // a page that was just approved needn't have the focus back yet
  linger: 700, lingerAll: 6000, // the window waits this long for the page's next step, and for all of them together
});

/** What a website may know about a refusal. Whether the vault is locked or who is in it is not part of that. */
const WHY = {
  cancelled: 'denied', muted: 'denied', expired: 'expired', unsupported: 'unsupported', refused: 'unsupported',
  notorder: 'not_an_order', cooldown: 'busy', focus: 'away',
};
const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });

export function createSigner({ call, isLocked, limits = LIMITS }) {
  const root = chrome.runtime.getURL(''), reviewURL = chrome.runtime.getURL(REVIEW);
  const docs = new Map();   // tab and document -> { port, jobs, bound }
  const line = [];          // jobs waiting for their turn
  const buckets = new Map(); // origin -> requests that needed no question
  const approved = new Map(); // tab and document -> when a person last said yes there
  let running = false, review = null, spare = null;

  // Session-only fixed codes. Never record origins, event text or identity data here.
  function note(tabId, code, method) {
    const entry = { tabId, code, at: Date.now() };
    const update = { nostrLast: entry };
    if (method === 'get_public_key') update.nostrLogin = entry;
    chrome.storage.session.set(update).catch(() => {});
  }

  function finish(job, result, code) {
    if (job.over) return;
    job.over = true;
    const i = line.indexOf(job);
    if (i >= 0) line.splice(i, 1);
    const doc = job.doc;
    doc.jobs.delete(job);
    if (!doc.jobs.size) {
      docs.delete(doc.key);
      doc.port?.disconnect();
    }
    note(job.tab, code, job.method);
    job.resolve(result === null ? { result: null, why: WHY[code] || 'unavailable' } : { result });
  }

  /** Everything a page still waits for, for one reason. */
  function drop(doc, code) {
    if (review?.job.doc === doc) end(review, null, code);
    for (const job of [...doc.jobs]) finish(job, null, code);
  }

  // A page can change paths with history.replaceState during login. Trust only the browser-provided document ID and a
  // live top-frame bridge.
  function bind(doc, id) {
    if (!doc.documentId) return Promise.resolve(); // older browsers: any navigation cancels (onUpdated)
    return doc.bound ??= new Promise((resolve, reject) => {
      const port = doc.port = chrome.tabs.connect(doc.tab, { name: 'nostr-document', documentId: doc.documentId });
      const deadline = setTimeout(() => reject(Error()), 2000);
      port.onDisconnect.addListener(() => {
        void chrome.runtime.lastError;
        clearTimeout(deadline);
        drop(doc, 'navigation');
        reject(Error());
      });
      port.onMessage.addListener((m) => {
        clearTimeout(deadline);
        if (Array.isArray(m?.ids) && m.ids.includes(id)) resolve();
        else reject(Error());
      });
    });
  }

  // ---- limits ----

  async function questions() {
    const { nostrAsked = [] } = await chrome.storage.session.get('nostrAsked');
    return (Array.isArray(nostrAsked) ? nostrAsked : []).filter((x) => Date.now() - x.at < limits.refusalTime);
  }
  async function save(all) { await chrome.storage.session.set({ nostrAsked: all.slice(-200) }); }
  async function saidNo(token) {
    await save((await questions()).map((x) => (x.token === token ? { ...x, no: Date.now() } : x)));
  }
  const tooMany = (mine) => mine.filter((x) => x.no).length >= limits.refusals ||
    mine.filter((x) => Date.now() - x.at < 60_000).length >= limits.windows;

  /** Requests answered without a question are slowed down, never refused: a page may have many messages to open. */
  async function pace(origin) {
    const now = Date.now();
    const b = buckets.get(origin) || { left: limits.burst, at: now };
    b.left = Math.min(limits.burst, b.left + (now - b.at) / 1000 * limits.perSecond) - 1;
    b.at = now;
    if (buckets.size > 200) buckets.clear();
    buckets.set(origin, b);
    if (b.left < 0) await sleep(-b.left * 1000 / limits.perSecond);
  }

  // ---- the line ----

  /** One request from the bridge in a page. origin and documentId come from the browser. */
  function request(m, tab, origin, documentId) {
    const refuse = (code) => { note(tab.id, code, m.method); return Promise.resolve({ result: null, why: WHY[code] }); };
    if (!tab.active || tab.incognito) return refuse('focus');
    const key = tab.id + ' ' + (documentId || '');
    let doc = docs.get(key);
    for (const job of doc?.jobs || []) {
      if (job.origin === origin && job.method === m.method && job.event === m.event && job.peer === (m.peer || '')) return job.answer;
    }
    if ((doc?.jobs.size || 0) >= limits.perPage || line.length >= 4 * limits.perPage) return refuse('cooldown');
    if (!doc) docs.set(key, doc = { key, tab: tab.id, documentId, jobs: new Set() });
    const job = { doc, tab: tab.id, origin, id: m.id, method: m.method, event: m.event, peer: m.peer || '', at: Date.now() };
    job.answer = new Promise((r) => { job.resolve = r; });
    doc.jobs.add(job);
    line.push(job);
    spare?.wake?.();
    note(tab.id, 'received', m.method);
    work();
    return job.answer;
  }

  async function work() {
    if (running) return;
    running = true;
    try {
      while (line.length) {
        const job = line.shift();
        await serve(job).catch(() => finish(job, null, 'bridge'));
        if (!line.length && spare) await Promise.race([sleep(limits.linger), new Promise((r) => { spare.wake = r; })]);
        if (!line.length || spare && (line[0].doc.key !== spare.key || Date.now() > spare.until)) closeSpare();
      }
    } finally {
      running = false;
    }
  }

  function closeSpare() {
    const w = spare;
    spare = null;
    if (w) chrome.windows.remove(w.windowId).catch(() => {});
  }

  /** The requesting page, if it is still the one in front. */
  async function source(job) {
    const tab = await chrome.tabs.get(job.tab);
    if (tab.pendingUrl || new URL(tab.url).origin !== job.origin) throw Object.assign(Error(), { stage: 'navigation' });
    if (!tab.active) throw Object.assign(Error(), { stage: 'focus' });
    return tab;
  }

  async function inFront(job) {
    for (const end = Date.now() + limits.focus; ;) {
      const tab = await source(job);
      if (Date.now() - (approved.get(job.doc.key) || 0) < limits.follow) return;
      if ((await chrome.windows.get(tab.windowId)).focused) return;
      if (Date.now() > end) throw Object.assign(Error(), { stage: 'focus' });
      await sleep(100);
    }
  }

  async function serve(job) {
    let stage = 'bridge', token = '';
    try {
      await bind(job.doc, job.id);
      if (job.over) return;
      if (Date.now() - job.at > limits.line) throw Object.assign(Error(), { stage: 'expired' });
      stage = 'cooldown';
      const mine = (await questions()).filter((x) => x.origin === job.origin);
      // A website that keeps asking after a no gets no further, not even to the vault.
      if (tooMany(mine)) throw Error();
      const last = Math.max(0, ...mine.map((x) => x.no || 0));
      if (Date.now() - last < limits.rest) await sleep(limits.rest - (Date.now() - last));
      await pace(job.origin);
      stage = 'navigation';
      await source(job);
      if (job.over) return;
      stage = 'native';
      const asked = Date.now();
      const res = await call('solcrypt.nostr_request', { v: 2, popup: true, origin: job.origin, id: job.id, method: job.method, peer: job.peer, event: job.event });
      token = res?.Pending?.Token || '';
      stage = 'navigation';
      await source(job);
      if (job.over) throw Error();
      stage = 'ticket';
      if (res?.V === 2 && res.ID === job.id && res.Answer) { finish(job, res.Answer, 'remembered'); return; }
      if (!token || res.Pending.Client !== job.origin || res.Pending.Method !== job.method) throw Error();
      stage = 'identity';
      const p = res.Pending, keys = res.Keys.filter((k) => !p.Event?.pubkey || p.Event.pubkey === k.Hex);
      if (!keys.length) throw Error();
      stage = 'focus';
      await inFront(job);
      stage = 'window';
      const r = { job, token, asked };
      r.closed = new Promise((done) => { r.done = done; });
      r.auth = await managed();
      r.data = { v: res.V || 1, client: job.origin, method: p.Method, event: p.Event, review: p.Review, raw: p.Raw, keys, preferred: res.Preferred,
        unlocked: !!r.auth, more: job.doc.jobs.size - 1 };
      if (job.over) throw Error();
      await show(r);
      token = ''; // the review answers for the ticket now
      await r.closed;
    } catch (e) {
      if (token) call('solcrypt.nostr_decision', { op: 'deny', token }).catch(() => {});
      finish(job, null, e?.stage || (stage === 'native' ? reason(e) : stage));
    }
  }

  function reason(e) {
    if (isLocked(e)) return 'locked';
    const known = { nostr_no_identity: 'identity', nostr_sign_in: 'signin', nostr_pin: 'pin', nostr_muted: 'muted', nostr_blocked: 'blocked', nostr_busy: 'busy',
      nostr_unsupported: 'unsupported', nostr_not_order: 'notorder', 'action not allowed through the browser extension': 'legacy' };
    if (Object.hasOwn(known, e?.message)) return known[e.message];
    return e?.code === 'not_installed' ? 'app' : e?.code === 'forbidden' ? 'refused' : 'native';
  }

  // Managed receipt stays inside the trusted extension. An ordinary local action or a raw ticket alone cannot authorize
  // an operation. A standalone copy keeps asking for the password.
  async function managed() {
    try {
      const pref = await chrome.storage.local.get('passwordEveryTime');
      if (pref.passwordEveryTime === true || root !== MANAGED || !navigator.platform.startsWith('Linux')) return null;
      const marker = await (await fetch(chrome.runtime.getURL('solcrypt-managed.json'), { cache: 'no-store' })).json();
      if (marker.Version !== chrome.runtime.getManifest().version || !/^[a-f0-9]{64}$/.test(marker.Token)) return null;
      return await crypto.subtle.importKey('raw', new TextEncoder().encode(marker.Token), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    } catch { return null; }
  }

  // ---- the question ----

  async function show(r) {
    review = r;
    r.timer = setTimeout(() => end(r, null, 'expired'), limits.answer - (Date.now() - r.asked));
    await save([...await questions(), { origin: r.job.origin, at: Date.now(), token: r.token }]);
    note(r.job.tab, 'opening', r.job.method);
    if (review !== r) return;
    if (spare?.key === r.job.doc.key) {
      Object.assign(r, { windowId: spare.windowId, tabId: spare.tabId });
      spare = null;
    } else {
      closeSpare();
      // No website input contributes to the window's address.
      const w = await chrome.windows.create({ type: 'popup', focused: true, width: 500, height: 730, url: 'about:blank' });
      if (review !== r) { chrome.windows.remove(w.id).catch(() => {}); return; }
      r.windowId = w.id;
      r.tabId = w.tabs[0].id;
    }
    await chrome.tabs.update(r.tabId, { url: reviewURL });
  }

  function end(r, result, code) {
    if (review !== r) return;
    review = null;
    clearTimeout(r.timer);
    const { job } = r, { doc } = job;
    if (result === null) {
      call('solcrypt.nostr_decision', { op: 'deny', token: r.token }).catch(() => {});
      if (r.windowId !== undefined) chrome.windows.remove(r.windowId).catch(() => {});
      if (['cancelled', 'muted', 'expired'].includes(code)) {
        saidNo(r.token).catch(() => {});
        drop(doc, code);
      }
    } else {
      // A person who says yes wants this website after all.
      questions().then((all) => save(all.map((x) => (x.origin === job.origin ? { ...x, no: 0 } : x)))).catch(() => {});
      if (approved.size > 200) approved.clear();
      approved.set(doc.key, Date.now());
      spare = { key: doc.key, windowId: r.windowId, tabId: r.tabId, until: Date.now() + limits.lingerAll };
      const late = job.method === 'get_public_key' && Date.now() - job.at >= 3000;
      code = late ? 'late' : 'returned';
    }
    finish(job, result, code);
    r.done();
  }

  // The background binds this port to one extension window it created itself.
  function connect(port) {
    if (port.name !== 'nostr-review') return;
    const r = review, s = port.sender;
    if (!r || r.port || s.id !== chrome.runtime.id || s.url !== reviewURL || s.frameId !== 0 ||
        !s.tab || s.tab.id !== r.tabId || s.tab.windowId !== r.windowId) { port.disconnect(); return; }
    r.port = port;
    note(r.job.tab, 'review', r.job.method);
    port.onDisconnect.addListener(() => end(r, null, 'cancelled'));
    port.postMessage(r.data);
    port.onMessage.addListener((m) => { decide(r, m).catch(() => end(r, null, 'decision')); });
  }

  async function decide(r, { key, password, remember, grant, mute }) {
    if (review !== r || r.busy) return;
    r.busy = true;
    const { job } = r;
    const check = async () => {
      await source(job);
      if (!(await chrome.windows.get(r.windowId)).focused || review !== r) throw Error();
    };
    if (mute !== true && !r.data.keys.some((k) => k.Hex === key)) throw Error();
    await check();
    if (mute === true) {
      await call('solcrypt.nostr_decision', { op: 'deny', token: r.token, remember: true });
      end(r, null, 'muted');
      return;
    }
    const may = r.data.v < 2 ? '' : { get_public_key: 'share', nip44_decrypt: 'read' }[job.method];
    const args = { op: 'approve', token: r.token, key, remember: remember === true, ...(grant && grant === may ? { grant } : {}) };
    if (r.auth && !password) {
      if ((await chrome.storage.local.get('passwordEveryTime')).passwordEveryTime === true) throw Error();
      const message = ['solcrypt.approve.v1', r.token, key, args.remember ? 'pin' : args.grant || 'once', ''].join('|');
      const proof = await crypto.subtle.sign('HMAC', r.auth, new TextEncoder().encode(message));
      args.proof = Array.from(new Uint8Array(proof), (b) => b.toString(16).padStart(2, '0')).join('');
    } else if (password) args.password = password;
    else throw Error();
    await check();
    const value = await call('solcrypt.nostr_decision', args);
    await source(job);
    if (review !== r || !value || job.method === 'get_public_key' && value !== key) throw Error();
    r.port.postMessage({ done: true });
    end(r, value);
  }

  chrome.tabs.onUpdated.addListener((id, change, tab) => {
    if (!change.url && change.status !== 'loading') return;
    for (const doc of [...docs.values()]) {
      if (doc.tab !== id) continue;
      // Chromium can announce a history change as 'loading' without a URL. Do not rely on URL equality for document
      // identity. Replacement disconnects the document port even if both URLs are identical.
      if (doc.port && !tab?.pendingUrl) {
        const here = [...doc.jobs][0]?.origin;
        try { if (new URL(change.url || tab?.url).origin === here) continue; } catch { /* drop */ }
      }
      drop(doc, 'navigation');
    }
  });
  chrome.tabs.onRemoved.addListener((id) => {
    if (spare?.tabId === id) { const w = spare; spare = null; w.wake?.(); }
    if (review && id === review.tabId) end(review, null, 'cancelled');
    for (const doc of [...docs.values()]) if (doc.tab === id) drop(doc, 'navigation');
  });
  chrome.runtime.onConnect.addListener(connect);
  return { request, note };
}
