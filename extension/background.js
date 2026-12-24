// SolCrypt background: the only client of the vault host (Options uses a separate update host). It keeps
// no secret beyond the moment it passes one on: credentials go from the host straight to the
// frame that asked for them, and a submitted login waits (in memory and the browser's
// memory-only session storage, never on disk) only until the person answers the save bar.
//
// Rules this file enforces (design/DESIGN.md "Browser extension"):
//   - the URL given to solcrypt.match / solcrypt.fill / solcrypt.save_login is the URL the browser
//     reports for the sending frame (sender.url) or tab, never one from a message;
//   - only the top frame, or a frame of the same registrable domain as the top frame, is filled;
//   - content scripts can only ask for their own frame's matches and fills; every other action
//     is for the extension's own pages, and only the allowlisted ones;
//   - a login saved for https is filled into a plain http page only after the person confirmed
//     the warning (allow_insecure) in the popup, never on the word of a web page's frame;
//   - nothing calls the vault on its own (no badge counts on navigation): every vault call is
//     something the person did, so SolCrypt's auto-lock keeps working.
import './lib/suffixes.js';
import './lib/urlmatch.js';
import './lib/messages.js';
import './lib/native.js';

const { url: U, msg: M, NativeClient, SolCryptError, isLocked } = globalThis.SolCrypt;

const HOST = 'app.solcrypt.native';
const SAVE_TTL = 5 * 60 * 1000;
const USER_TTL = 10 * 60 * 1000;
const EXT_ORIGIN = chrome.runtime.getURL('');

// Only a trusted Options click may select the fixed side-by-side channel.
const selected = chrome.storage.local ? chrome.storage.local.get('signedChannel').then(
  x => x.signedChannel === true ? 'app.solcrypt.channel' : HOST) : Promise.resolve(HOST);
const native = selected.then(name => new NativeClient(() => chrome.runtime.connectNative(name), {
  lastError: (port) => chrome.runtime.lastError || port.error || null,
}));

// ---- status cache ---------------------------------------------------------------------------

/** The last solcrypt.status we saw, adjusted by lock/unlock answers. Not a secret. */
let status = null;

async function call(action, args = {}) {
  try {
    const res = await (await native).call(action, args);
    if (action === 'solcrypt.status') status = res;
    if (action === 'solcrypt.unlock' && status) status = { ...status, locked: false };
    if (action === 'solcrypt.lock' && status) status = { ...status, locked: true };
    return res;
  } catch (e) {
    if (isLocked(e) && status) status = { ...status, locked: true };
    throw e;
  }
}

function errorOf(e) {
  return { code: e?.code || 'internal', message: String(e?.message || e || 'failed') };
}

// ---- frames ---------------------------------------------------------------------------------

/** tabId -> Map(frameId -> {url, login, focusedAt}); what content scripts reported. */
const frames = new Map();

function noteFrame(sender, m) {
  const tab = sender.tab.id;
  if (!frames.has(tab)) frames.set(tab, new Map());
  const f = frames.get(tab);
  const prev = f.get(sender.frameId) || {};
  f.set(sender.frameId, { url: sender.url, login: m.login, focusedAt: m.focused ? Date.now() : prev.focusedAt || 0 });
}

/** Whether the frame that sent a message may be filled (top frame, or same site as the top). */
function frameAllowed(sender) {
  if (!sender.tab || !U.fillable(sender.url)) return false;
  if (sender.origin === 'null') return false; // a sandboxed document: the address is the site's, the page is not
  if (sender.frameId === 0) return true;
  return U.sameSite(sender.url, sender.tab.url);
}

/** The frame of tab to fill: the one with a focused login field, else the top frame. */
function pickFrame(tab) {
  const f = frames.get(tab.id);
  let best = null;
  if (f) {
    for (const [id, st] of f) {
      if (!st.login) continue;
      if (id !== 0 && !U.sameSite(st.url, tab.url)) continue;
      if (!best || st.focusedAt > best.focusedAt || (st.focusedAt === best.focusedAt && id === 0)) best = { id, ...st };
    }
  }
  return best ? { frameId: best.id, url: best.url } : { frameId: 0, url: tab.url };
}

/** tabId -> {id, frameId, url, at}: the insecure fill the person just confirmed in the popup. */
const confirmed = new Map();
const CONFIRM_TTL = 10 * 1000;

/** Whether the person just confirmed filling login id into this very frame; good once. */
function takeConfirmed(sender, id) {
  const c = confirmed.get(sender.tab.id);
  if (!c || c.id !== id || c.frameId !== sender.frameId || c.url !== sender.url) return false;
  confirmed.delete(sender.tab.id);
  return Date.now() - c.at < CONFIRM_TTL;
}

chrome.tabs.onRemoved.addListener((tabId) => {
  confirmed.delete(tabId);
  frames.delete(tabId);
  dropPending(tabId);
  usernames.delete(tabId);
});

function toTab(tabId, frameId, message) {
  return chrome.tabs.sendMessage(tabId, message, { frameId }).catch(() => null);
}

// ---- fill -----------------------------------------------------------------------------------

/**
 * Fills the best match into tab (Ctrl+Shift+L, the context menu): one match fills, several
 * show the dropdown in the frame, none or locked say so there.
 */
async function fillBest(tab, frameId, frameUrl) {
  if (!tab || tab.id === undefined) return;
  let target = frameId === undefined ? pickFrame(tab) : { frameId, url: frameUrl || tab.url };
  if (target.frameId !== 0 && !U.sameSite(target.url, tab.url)) {
    await toTab(tab.id, target.frameId, { type: 'bg.toast', text: 'SolCrypt does not fill frames from another site.' });
    return;
  }
  if (!U.fillable(target.url)) return;
  let rows;
  try {
    rows = await call('solcrypt.match', { url: target.url });
  } catch (e) {
    if (isLocked(e)) {
      openPopup();
      await toTab(tab.id, target.frameId, { type: 'bg.toast', text: 'SolCrypt is locked. Unlock it from the toolbar.' });
    } else {
      await toTab(tab.id, target.frameId, { type: 'bg.toast', text: errorOf(e).message });
    }
    return;
  }
  if (!rows?.length) {
    await toTab(tab.id, target.frameId, { type: 'bg.toast', text: 'No SolCrypt logins for this site.' });
  } else if (rows.length === 1) {
    await toTab(tab.id, target.frameId, { type: 'bg.fill', id: rows[0].id });
  } else {
    await toTab(tab.id, target.frameId, { type: 'bg.showMatches' });
  }
}

function openPopup() {
  try { chrome.action.openPopup?.()?.catch?.(() => {}); } catch { /* needs a gesture in some browsers */ }
}

// ---- saving ---------------------------------------------------------------------------------

/** tabId -> {user, site, at}: the identifier typed on the first step of a multi-step login. */
const usernames = new Map();

/** tabId -> {token, url, user, pass, update, locked, at}: a login waiting for the save bar. */
const pending = new Map();

function randomToken() {
  const b = crypto.getRandomValues(new Uint8Array(16));
  return [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
}

function siteOf(u) {
  const p = U.parse(u);
  return p ? (p.special ? p.host + ':' + p.port : U.registrableDomain(p.host)) : '';
}

async function setPending(tabId, p) {
  pending.set(tabId, p);
  try { await chrome.storage.session.set({ ['save:' + tabId]: p }); } catch { /* memory copy still works */ }
  chrome.alarms.create('save:' + tabId, { when: p.at + SAVE_TTL });
  chrome.action.setBadgeText({ tabId, text: '+' }).catch(() => {});
}

async function getPending(tabId) {
  let p = pending.get(tabId);
  if (!p) {
    try { p = (await chrome.storage.session.get('save:' + tabId))['save:' + tabId]; } catch { p = null; }
  }
  if (p && Date.now() - p.at >= SAVE_TTL) { await dropPending(tabId); p = null; }
  return p || null;
}

async function dropPending(tabId) {
  pending.delete(tabId);
  chrome.alarms.clear('save:' + tabId);
  try { await chrome.storage.session.remove('save:' + tabId); } catch { /* fine */ }
  chrome.action.setBadgeText({ tabId, text: '' }).catch(() => {});
}

/** What the bar and the popup may see of a pending save: no password. */
function summary(p) {
  return p && { token: p.token, host: U.displayHost(p.url), user: p.user, update: p.update, locked: p.locked };
}

async function onSubmitted(sender, user, pass) {
  if (!frameAllowed(sender)) return;
  const tabId = sender.tab.id;
  if (!user) {
    const u = usernames.get(tabId);
    if (u && u.site === siteOf(sender.url) && Date.now() - u.at < USER_TTL) user = u.user;
  }
  let update = false, locked = false;
  try {
    const rows = await call('solcrypt.match', { url: sender.url });
    const mine = (rows || []).filter((r) => (r.user || '') === user);
    const same = mine.find((r) => !r.insecure);
    // Only a login saved for https, on a plain http page: say nothing, or whoever made the page
    // could learn from it whether a password is right.
    if (!same && mine.length) return;
    if (same) {
      const cur = await call('solcrypt.fill', { id: same.id, url: sender.url }); // compared here, never sent to the page
      if (cur.pass === pass) return; // nothing new: no bar
      update = true;
    }
  } catch (e) {
    if (!isLocked(e)) return; // host missing etc.: nowhere to save to anyway
    locked = true;
  }
  const p = { token: randomToken(), url: sender.url, user, pass, update, locked, at: Date.now() };
  await setPending(tabId, p);
  await toTab(tabId, 0, { type: 'bg.showSave', save: summary(p) });
}

/** The person answered the save bar (or the popup): save or forget the pending login. */
async function onSaveAnswer(tabId, token, save) {
  const p = await getPending(tabId);
  if (!p || p.token !== token) throw new SolCryptError('not_found', 'nothing to save');
  if (!save) { await dropPending(tabId); return { saved: false }; }
  const res = await call('solcrypt.save_login', { url: p.url, user: p.user, pass: p.pass });
  await dropPending(tabId);
  return { saved: true, created: !!res?.created };
}

// ---- clipboard ------------------------------------------------------------------------------

/** Clears the clipboard after the popup copied a secret (the popup itself is gone by then). */
async function armClipboard(seconds) {
  const s = seconds || status?.clip_clear || 30;
  await chrome.alarms.create('raypass-clip', { when: Date.now() + s * 1000 });
}

async function clearClipboard() {
  if (chrome.offscreen) {
    try {
      if (!(await chrome.offscreen.hasDocument?.())) {
        await chrome.offscreen.createDocument({
          url: 'offscreen/offscreen.html', reasons: ['CLIPBOARD'],
          justification: 'Clear a password SolCrypt copied once its time is up',
        });
      }
      await chrome.runtime.sendMessage({ type: 'offscreen.clear' });
      await chrome.offscreen.closeDocument();
    } catch { /* nothing more we can do */ }
    return;
  }
  // Firefox: the background is a page with a document.
  try {
    const onCopy = (e) => { e.clipboardData.setData('text/plain', ''); e.preventDefault(); };
    document.addEventListener('copy', onCopy, { once: true });
    document.execCommand('copy');
  } catch {
    try { await navigator.clipboard.writeText(''); } catch { /* gone */ }
  }
}

chrome.alarms.onAlarm.addListener((a) => {
  if (a.name === 'raypass-clip') clearClipboard();
  if (a.name.startsWith('save:')) dropPending(Number(a.name.slice(5))); // nobody answered
});

// ---- messages -------------------------------------------------------------------------------

// One active prompt. Only a validated, unlocked, unblocked request gets a
// window. No website input contributes to the window URL or the decision.
const reviewURL = chrome.runtime.getURL('popup/approval.html');
let review = null;
// Only one short-lived receipt. The vault checks it afresh for every
// disclosure. No identity, password or receipt in extension storage.
let loginRetry = null;
// Session-only fixed codes. Never record origins, event text or identity data here.
function signerStatus(tabId, code, method) {
  const entry = {tabId, code, at:Date.now()};
  const update = {nostrLast:entry};
  if (method === 'get_public_key') update.nostrLogin = entry;
  chrome.storage.session.set(update).catch(() => {});
}

function endReview(r, result = null, code = 'cancelled') {
  if (review !== r) return;
  review = null;
  clearTimeout(r.timer);
  r.documentPort?.disconnect();
  const late = r.method === 'get_public_key' && Date.now() - r.started >= 3000;
  signerStatus(r.source, result ? (r.retried ? 'retried' : late ? 'late' : 'returned') : code, r.method);
  if (!result && r.token) call('solcrypt.nostr_decision', { op:'deny', token:r.token }).catch(() => {});
  if (r.windowId !== undefined) {
    chrome.windows.remove(r.windowId).catch(() => {}).finally(() => r.resolve({result}));
  } else r.resolve({result});
}

// A page can change paths with history.replaceState during login. Trust
// only the browser-provided document ID and a live top-frame bridge.
function bindDocument(r, documentId, id) {
  if (!documentId) return Promise.resolve(); // retain strict URL cancellation on older browsers
  return new Promise((resolve,reject) => {
    const port = r.documentPort = chrome.tabs.connect(r.source, {name:'nostr-document', documentId});
    const deadline = setTimeout(() => { reject(Error()); }, 2000);
    port.onDisconnect.addListener(() => {
      void chrome.runtime.lastError;
      clearTimeout(deadline);
      endReview(r, null, 'navigation');
      reject(Error());
    });
    port.onMessage.addListener(reply => {
      clearTimeout(deadline);
      if (reply?.id === id && review === r) resolve();
      else reject(Error());
    });
  });
}

async function promptNostr(m, tab, origin, documentId) {
  if (review || !tab.active || tab.incognito) {
    signerStatus(tab.id, review ? 'busy' : 'focus', m.method);
    return {result:null};
  }
  let resolve;
  const finished = new Promise(done => { resolve = done; });
  const r = review = { source:tab.id, origin, resolve, method:m.method, documentId, started:Date.now() };
  r.timer = setTimeout(() => endReview(r, null, 'expired'), 60000);
  let stage = 'bridge';
  signerStatus(tab.id, 'received', m.method);
  try {
    await bindDocument(r, documentId, m.id);
    if (review !== r) return finished;
    const now = Date.now();
    const { nostrCooldown = [] } = await chrome.storage.session.get('nostrCooldown');
    const recent = nostrCooldown.filter(x => now - x.at < 60000);
    stage = 'cooldown';
    const grant = loginRetry;
    const repeat = m.method === 'get_public_key' && !m.event && !!documentId && grant?.source === tab.id &&
      grant.origin === origin && grant.documentId === documentId && grant.until > now && grant.remaining > 0;
    if (recent.length >= 8 || !repeat && recent.some(x => x.origin === origin && now - x.at < 2500)) throw Error();
    stage = 'focus';
    if (!(await chrome.windows.get(tab.windowId)).focused || review !== r) throw Error();
    stage = 'native';
    if (repeat) {
      const response = await call('solcrypt.nostr_request', {
        origin, id:m.id, method:m.method, popup:true, retry:grant.receipt,
      });
      if (response?.Pending?.Token) r.token = response.Pending.Token;
      if (response?.id !== m.id || !/^[0-9a-f]{64}$/.test(response.public)) throw Error();
      const source = await chrome.tabs.get(r.source);
      if (!source.active || source.pendingUrl || new URL(source.url).origin !== origin ||
          !(await chrome.windows.get(source.windowId)).focused || review !== r || loginRetry !== grant) throw Error();
      grant.remaining--;
      r.retried = true;
      endReview(r, response.public);
      return finished;
    }
    const { Pending:p, Keys:keys, Preferred:preferred } = await call('solcrypt.nostr_request', {
      origin, id:m.id, method:m.method, event:m.event, popup:true,
    });
    stage = 'ticket';
    if (!p?.Token || p.Client !== origin || p.Method !== m.method) throw Error();
    if (review !== r) {
      await call('solcrypt.nostr_decision', { op:'deny', token:p.Token });
      return finished;
    }
    r.token = p.Token;
    // Managed receipt stays inside the trusted extension. An ordinary
    // local action or a raw ticket alone cannot authorize this operation.
    try {
      const pref = await chrome.storage.local.get('passwordEveryTime');
      if (pref.passwordEveryTime !== true && EXT_ORIGIN === 'chrome-extension://nophamhaahdfdhocbagichcklnlnngdi/' && navigator.platform.startsWith('Linux')) {
        const marker = await (await fetch(chrome.runtime.getURL('solcrypt-managed.json'), {cache:'no-store'})).json();
        if (marker.Version === chrome.runtime.getManifest().version && /^[a-f0-9]{64}$/.test(marker.Token)) {
          r.auth = await crypto.subtle.importKey('raw', new TextEncoder().encode(marker.Token), {name:'HMAC',hash:'SHA-256'}, false, ['sign']);
        }
      }
    } catch { /* standalone extension retains password approval */ }
    if (review !== r) return finished;
    r.data = { unlocked:!!r.auth, client:origin, canRetry:!!documentId && m.method === 'get_public_key', preferred, method:p.Method, event:p.Event,
      keys:keys.filter(k => !p.Event?.pubkey || p.Event.pubkey === k.Hex) };
    stage = 'identity';
    if (!r.data.keys.length) throw Error();
    await chrome.storage.session.set({ nostrCooldown:[...recent, {origin, at:now}] });
    stage = 'navigation';
    const source = await chrome.tabs.get(r.source);
    if (!source.active || new URL(source.url).origin !== origin || review !== r) throw Error();
    stage = 'window';
    signerStatus(tab.id, 'opening', m.method);
    const w = await chrome.windows.create({ type:'popup', focused:true, width:500, height:730, url:'about:blank' });
    if (review !== r) { await chrome.windows.remove(w.id); return finished; }
    r.windowId = w.id;
    r.tabId = w.tabs[0].id;
    await chrome.tabs.update(r.tabId, { url:reviewURL });
  } catch (e) {
    if (stage === 'native') {
      if (m.method === 'get_public_key' && loginRetry?.source === tab.id) loginRetry = null;
      if (isLocked(e)) stage = 'locked';
      else if (e?.message === 'nostr_no_identity') stage = 'identity';
      else if (e?.message === 'nostr_pin') stage = 'pin';
      else if (e?.message === 'nostr_muted') stage = 'muted';
      else if (e?.message === 'nostr_blocked') stage = 'blocked';
      else if (e?.message === 'nostr_busy') stage = 'busy';
      else if (e?.message === 'action not allowed through the browser extension') stage = 'legacy';
      else if (e?.code === 'not_installed') stage = 'app';
      else if (e?.code === 'forbidden') stage = 'refused';
    }
    endReview(r, null, stage);
  }
  return finished;
}

chrome.tabs.onUpdated.addListener((id, change, tab) => {
  const r = review;
  if (r?.source !== id || (!change.url && change.status !== 'loading')) return;
  // Chromium can announce a history change as 'loading' without a URL.
  // Do not rely on URL equality for document identity. Replacement
  // disconnects the document port even if both URLs are identical.
  if (r.documentPort && !tab?.pendingUrl) {
    try { if (new URL(change.url || tab?.url).origin === r.origin) return; } catch { /* reject */ }
  }
  endReview(r, null, 'navigation');
});
chrome.tabs.onRemoved.addListener(id => {
  if (loginRetry?.source === id) loginRetry = null;
  if (review && (id === review.source || id === review.tabId)) endReview(review);
});
chrome.runtime.onConnect.addListener(port => {
  if (port.name !== 'nostr-review') return;
  const r = review, s = port.sender;
  if (!r || r.port || s.id !== chrome.runtime.id || s.url !== reviewURL || s.frameId !== 0 ||
      !s.tab || s.tab.id !== r.tabId || s.tab.windowId !== r.windowId) { port.disconnect(); return; }
  r.port = port;
  signerStatus(r.source, 'review', r.method);
  port.onDisconnect.addListener(() => endReview(r));
  port.postMessage(r.data);
  port.onMessage.addListener(async ({ key, password, remember, mute, retry }) => {
    if (review !== r || r.busy) return;
    r.busy = true;
    try {
      const source = await chrome.tabs.get(r.source);
      if (!source.active || new URL(source.url).origin !== r.origin || (mute !== true && !r.data.keys.some(k => k.Hex === key)) ||
          !(await chrome.windows.get(r.windowId)).focused || review !== r) throw Error();
      if (mute === true) {
        await call('solcrypt.nostr_decision', {op:'deny', token:r.token, remember:true});
        endReview(r,null,'muted');
        return;
      }
      const receipt = retry === true && r.data.canRetry ? crypto.randomUUID().replaceAll('-', '') : '';
      const args = { op:'approve', token:r.token, key, remember:remember === true, ...(receipt ? {retry:receipt} : {}) };
      if (r.auth && !password) {
        if ((await chrome.storage.local.get('passwordEveryTime')).passwordEveryTime === true) throw Error();
        const message = ['solcrypt.approve.v1',r.token,key,args.remember?'pin':'once',receipt].join('|');
        const proof = await crypto.subtle.sign('HMAC',r.auth,new TextEncoder().encode(message));
        args.proof = Array.from(new Uint8Array(proof),b=>b.toString(16).padStart(2,'0')).join('');
      } else if (password) args.password = password;
      else throw Error();
      if (review !== r || source.pendingUrl || !(await chrome.windows.get(r.windowId)).focused || review !== r) throw Error();
      const value = await call('solcrypt.nostr_decision', args);
      const current = await chrome.tabs.get(r.source);
      if (review !== r || !current.active || current.pendingUrl || new URL(current.url).origin !== r.origin) throw Error();
      if (r.method === 'get_public_key') {
        if (value !== key) throw Error();
        loginRetry = receipt ? {receipt, origin:r.origin, source:r.source, documentId:r.documentId,
          until:Date.now()+60000, remaining:6} : null;
      }
      endReview(r, value);
    } catch { endReview(r, null, "decision"); }
  });
});

async function onContent(m, sender) {
  if (m.type === 'cs.nostr') {
    const origin = new URL(sender.url).origin;
    if (sender.frameId !== 0 || !sender.tab?.url || !origin.startsWith('https://') ||
        new URL(sender.tab.url).origin !== origin || (sender.origin !== undefined && sender.origin !== origin)) {
      if (sender.frameId === 0 && sender.tab) signerStatus(sender.tab.id, 'origin', m.method);
      throw new SolCryptError('forbidden', 'Top-level HTTPS required');
    }
    return promptNostr(m, sender.tab, origin, sender.documentId);
  }
  switch (m.type) {
    case 'cs.state':
      if (frameAllowed(sender)) noteFrame(sender, m);
      return {};
    case 'cs.matches': {
      if (!frameAllowed(sender)) throw new SolCryptError('forbidden', 'SolCrypt does not fill this frame');
      try {
        return { items: (await call('solcrypt.match', { url: sender.url })) || [] };
      } catch (e) {
        if (isLocked(e)) return { locked: true, items: [] };
        throw e;
      }
    }
    case 'cs.fill': {
      if (!frameAllowed(sender)) throw new SolCryptError('forbidden', 'SolCrypt does not fill this frame');
      const args = { id: m.id, url: sender.url };
      if (takeConfirmed(sender, m.id)) args.allow_insecure = true;
      const r = await call('solcrypt.fill', args);
      return { user: r.user || '', pass: r.pass || '', totp: r.totp || '' };
    }
    case 'cs.username':
      if (frameAllowed(sender) && m.user) usernames.set(sender.tab.id, { user: m.user, site: siteOf(sender.url), at: Date.now() });
      return {};
    case 'cs.submitted':
      onSubmitted(sender, m.user, m.pass);
      return {};
    case 'cs.pendingSave':
      if (sender.frameId !== 0) return { save: null };
      return { save: summary(await getPending(sender.tab.id)) };
    case 'cs.saveAnswer':
      if (sender.frameId !== 0) throw new SolCryptError('forbidden', 'not the top frame');
      return onSaveAnswer(sender.tab.id, m.token, m.save);
    case 'cs.openPopup':
      openPopup();
      return {};
  }
  throw new SolCryptError('bad_request', 'unknown message');
}

async function onExt(m) {
  switch (m.type) {
    case 'ext.call':
      return { result: await call(m.action, m.args || {}) };
    case 'ext.status':
      return { result: await call('solcrypt.status') };
    case 'ext.fillTab': {
      const tab = await chrome.tabs.get(m.tabId);
      const t = pickFrame(tab);
      if (m.allowInsecure === true) confirmed.set(tab.id, { id: m.id, frameId: t.frameId, url: t.url, at: Date.now() });
      const r = await chrome.tabs.sendMessage(tab.id, { type: 'bg.fill', id: m.id }, { frameId: t.frameId }).catch(() => null);
      if (!r) throw new SolCryptError('not_found', 'no login form on this page');
      if (r.error) throw new SolCryptError(r.error.code, r.error.message);
      return r;
    }
    case 'ext.fillGenerated': {
      const tab = await chrome.tabs.get(m.tabId);
      const t = pickFrame(tab);
      if (t.frameId !== 0 && !U.sameSite(t.url, tab.url)) throw new SolCryptError('forbidden', 'frame from another site');
      const r = await chrome.tabs.sendMessage(tab.id, { type: 'bg.fillPassword', password: m.password, url: t.url }, { frameId: t.frameId }).catch(() => null);
      if (!r?.filled) throw new SolCryptError('not_found', 'no password field on this page');
      return r;
    }
    case 'ext.pendingSave':
      return { save: summary(await getPending(m.tabId)) };
    case 'ext.saveAnswer': {
      const r = await onSaveAnswer(m.tabId, m.token, m.save);
      if (r.saved) toTab(m.tabId, 0, { type: 'bg.toast', text: 'Saved to SolCrypt.' });
      toTab(m.tabId, 0, { type: 'bg.hideSave' });
      return r;
    }
    case 'ext.clipArm':
      await armClipboard(m.seconds);
      return {};
    case 'ext.ping': {
      const host = await (await native).call('ping');
      let st = null, err = null;
      try { st = await call('solcrypt.status'); } catch (e) { err = errorOf(e); }
      return { host, status: st, error: err, signedChannel:(await selected) === 'app.solcrypt.channel' };
    }
  }
  throw new SolCryptError('bad_request', 'unknown message');
}

chrome.runtime.onMessage.addListener((m, sender, reply) => {
  if (sender.id !== chrome.runtime.id) return false;
  if (m && typeof m.type === 'string' && m.type.startsWith('offscreen.')) return false;
  const fromExt = typeof sender.url === 'string' && sender.url.startsWith(EXT_ORIGIN);
  let work;
  try {
    if (fromExt) work = onExt(M.ext(m));
    else if (sender.tab && Number.isInteger(sender.frameId)) work = onContent(M.content(m), sender);
    else throw new SolCryptError('forbidden', 'unknown sender');
  } catch (e) {
    reply({ ok: false, error: { code: 'bad_request', message: e.message } });
    return false;
  }
  work.then((r) => reply({ ok: true, ...r }), (e) => reply({ ok: false, error: errorOf(e) }));
  return true; // reply comes later
});

// ---- menus, keys, toolbar -------------------------------------------------------------------

// Unpacked reload destroys Options. Return only after a recent, explicit
// helper switch. Never take a destination or a host name from storage.
async function returnToOptions() {
  if (!chrome.storage.local || EXT_ORIGIN !== 'chrome-extension://nophamhaahdfdhocbagichcklnlnngdi/') return;
  const { helperReturnAt } = await chrome.storage.local.get('helperReturnAt');
  if (!Number.isSafeInteger(helperReturnAt)) return;
  await chrome.storage.local.remove('helperReturnAt');
  const age = Date.now() - helperReturnAt;
  if (age >= 0 && age < 30000 && await selected === 'app.solcrypt.channel') {
    await chrome.runtime.openOptionsPage();
  }
}

chrome.runtime.onInstalled.addListener(() => {
  returnToOptions().catch(() => {});
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: 'raypass-fill', title: 'Fill with SolCrypt', contexts: ['editable'],
      documentUrlPatterns: ['http://*/*', 'https://*/*'],
    });
  });
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === 'raypass-fill') fillBest(tab, info.frameId ?? 0, info.frameUrl || info.pageUrl);
});

chrome.commands.onCommand.addListener(async (command, tab) => {
  if (command !== 'fill') return;
  if (!tab) [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  fillBest(tab);
});

chrome.action.setBadgeBackgroundColor?.({ color: '#E8A100' });
