// SolCrypt UI core: the one place that calls actions, holds state, copies to the clipboard and
// locks. Invariants:
//  - every operation is a solcrypt.* action through sol.js (no other network);
//  - secrets (a revealed item, an edit draft, a generated password) live only in `state` in
//    memory and in the DOM while shown; wipe() drops all of them, and it runs on every lock,
//    including the `locked` error from any call;
//  - localStorage only ever holds UI preferences (generator options, sidebar), never items,
//    names or secrets;
//  - data reaches the DOM through html`` (escaped) or textContent only;
//  - work that awaits takes session.guard() first and drops its result once the guard turns
//    false (a lock, a wipe or a new unlocked session happened meanwhile), so a late answer can
//    never draw, reveal or copy data of a vault that is no longer open.
import { call, html, render } from '/sol.js';
import { toast, closePopover } from '/kit/kit.js';
import { isLocked, clipDecision, makeSession } from '/lib.js';
import { watchLockState } from '/lockwatch.js';

/** The UI state. `rows`/`trash` are list rows (no secrets); `item` is a revealed item. */
export const state = {
  status: null,          // solcrypt.status output
  identities: [], // owner-only public keys, never ordinary item IDs
  rows: [],              // solcrypt.list (not trashed)
  trash: [],             // solcrypt.list {trash: true}
  view: { kind: 'all' }, // all | fav | type | folder | trash | generator | health | settings
  query: '',
  sel: null,             // selected item id (single selection: at most one item)
  item: null,            // the selected item, from solcrypt.get (secrets)
  reveal: new Set(),     // revealed field keys of the selected item
  edit: null,            // {id|null, type, draft} while editing or adding
  totp: null,            // {id, code, period, remaining, digits, at}
  gen: null,             // last generated password {password, entropy_bits}
  health: null,          // solcrypt.health output
  loaded: false,
};

/** The unlocked vault session: wipe() ends it; see makeSession in lib.js. */
export const session = makeSession();

/**
 * Callbacks the app module sets: draw() repaints the vault, locked() shows the unlock screen,
 * lockState({locked, locks_in}) hears the app's live lock state (watchLock).
 */
export const hooks = { draw() {}, locked() {}, lockState() {} };

// ---------- preferences (UI only, never vault data) ----------

/** Per-browser UI preferences in localStorage; failures are ignored (private mode). */
export const prefs = {
  get(k, d) { try { const v = localStorage.getItem('raypass-' + k); return v === null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem('raypass-' + k, JSON.stringify(v)); } catch { /* optional */ } },
};

// ---------- actions ----------

/**
 * Calls solcrypt.<name>. A `locked` answer wipes every secret and shows the unlock screen, then
 * rethrows (callers usually ignore it: the screen already says what happened).
 */
export async function rp(name, args) {
  try {
    const out = await call('solcrypt.' + name, args === undefined ? {} : args);
    if (name === 'status') state.status = out;
    else if (name === 'settings' && state.status && out) state.status = { ...state.status, ...out };
    return out;
  } catch (e) {
    if (isLocked(e)) { wipe(); hooks.locked(); }
    throw e;
  }
}

/** Shows an error as a toast, except `locked` (the unlock screen is the message). */
export function fail(e) {
  if (isLocked(e)) return;
  toast(e?.message || String(e), { kind: 'error' });
}

/** Runs an action, toasting failures; resolves to its output or null. */
export async function act(name, args) {
  try { return await rp(name, args); } catch (e) { fail(e); return null; }
}

// ---------- lock and wipe ----------

/**
 * Drops every secret the UI holds: revealed item, drafts, codes, generated passwords, dialogs,
 * open menus and popovers, the selection and the search. It also ends the session, so answers
 * still on their way are dropped when they arrive. The clipboard timer is left running: a
 * copied secret is still cleared on time after a lock.
 */
export function wipe() {
  session.bump();
  closePopover(); // an item menu holds the row it was opened on: close it before the DOM goes
  state.sel = null; state.query = '';
  const q = document.getElementById('q');
  if (q) q.value = '';
  state.item = null; state.edit = null; state.totp = null; state.gen = null; state.health = null;
  state.reveal.clear();
  state.identities = []; state.rows = []; state.trash = []; state.loaded = false;
  stopTotp();
  for (const d of document.querySelectorAll('sol-dialog, sol-sheet')) { try { d.close(); } catch { /* not open */ } d.remove(); }
  // The sidebar's folder names come from the vault too.
  for (const id of ['detail', 'tool', 'rows', 'tiles', 'folders']) document.getElementById(id)?.replaceChildren();
  const t = document.getElementById('folders-title');
  if (t) t.hidden = true;
}

/** Locks the vault now (solcrypt.lock), then shows the unlock screen. */
export async function lockNow() {
  wipe();
  try { await call('solcrypt.lock', {}); } catch { /* locked or unreachable: either way we are locked here */ }
  hooks.locked();
}

// Auto-lock: the app locks itself after s.auto_lock minutes without use, for every client at
// once, and pushes its lock state to this page over /lockstate (ui/lockwatch.js; Sol's daemon
// streams it through). The page never locks the vault on its own idleness (another client,
// such as the browser extension, may be using it) and keeps no timer: when the app says
// locked, the page wipes and shows the unlock screen; when another client unlocks, the page
// can open the vault again. No polling.
let stopWatch = null;

/** Starts following the app's lock state (once); every state goes to hooks.lockState. */
export function watchLock() {
  if (stopWatch) return;
  stopWatch = watchLockState((s) => {
    if (state.status) state.status = { ...state.status, locked: s.locked, locks_in: s.locks_in };
    hooks.lockState(s);
  });
}

// ---------- TOTP timer (one at a time, for the item on screen) ----------

let totpTick = 0;
/** Stops the code countdown. */
export function stopTotp() { clearInterval(totpTick); totpTick = 0; }
/** Starts the once-a-second countdown; `onTick` repaints the ring, `onExpire` fetches a new code. */
export function startTotp(onTick) { stopTotp(); totpTick = setInterval(onTick, 250); }

// ---------- clipboard ----------

let clip = null; // {value, timer}
async function writeClip(text) {
  if (navigator.clipboard?.writeText) { await navigator.clipboard.writeText(text); return; }
  const t = document.createElement('textarea');
  t.value = text; t.setAttribute('readonly', ''); t.className = 'offscreen';
  document.body.append(t); t.select();
  const ok = document.execCommand('copy');
  t.remove();
  if (!ok) throw new Error('Copying is not allowed here');
}

/**
 * Copies `value`. Secrets are cleared from the clipboard after s.clip_clear seconds, but only if
 * the clipboard still holds what we put there (lib.js clipDecision). `alive` (a session guard)
 * stops a copy whose value was fetched before a lock.
 */
export async function copy(value, label, { secret = true, alive = null } = {}) {
  if (value === undefined || value === null || value === '') return;
  if (alive && !alive()) return; // fetched in a vault session that has ended
  try { await writeClip(String(value)); } catch (e) { toast('Could not copy: ' + (e?.message || e), { kind: 'error' }); return; }
  const secs = state.status?.clip_clear ?? 30;
  if (clip) clearTimeout(clip.timer);
  clip = null;
  if (secret && secs > 0) {
    clip = { value: String(value), timer: setTimeout(clearClip, secs * 1000) };
    toast(`${label} copied · clears in ${secs} s`);
  } else toast(`${label} copied`);
}

async function clearClip() {
  if (!clip) return;
  let readable = false, current = '';
  try { current = await navigator.clipboard.readText(); readable = true; } catch { readable = false; }
  const what = clipDecision({ readable, current, ours: clip.value, focused: document.hasFocus() });
  if (what === 'defer') { addEventListener('focus', clearClip, { once: true }); return; }
  if (what === 'clear') { try { await writeClip(''); } catch { /* nothing more we can do */ } }
  clip = null;
}

// ---------- dialogs ----------

/** Opens a <sol-dialog> with `body` (html``) and resolves with what `wire(dlg, done)` passes to done. */
export function dialog(heading, body, wire) {
  return new Promise((resolve) => {
    const d = document.createElement('sol-dialog');
    d.setAttribute('heading', heading);
    const box = document.createElement('div');
    render(box, body);
    d.append(box);
    let result = null;
    const done = (v) => { result = v; d.close(); };
    d.addEventListener('close', () => { d.remove(); resolve(result); });
    document.body.append(d);
    wire(d, done);
    queueMicrotask(() => { d.show(); d.querySelector('[autofocus]')?.focus(); });
  });
}

/** Asks to confirm; resolves true or false. */
export async function confirmBox(heading, message, okLabel, { danger = false } = {}) {
  const r = await dialog(heading, html`<p class="dlg-text">${message}</p>
    <div class="dlg-actions"><button type="button" data-v="no">Cancel</button><button type="button" class="${danger ? 'danger primary' : 'primary'}" data-v="yes" autofocus>${okLabel}</button></div>`,
  (d, done) => d.addEventListener('click', (e) => { const b = e.target.closest('[data-v]'); if (b) done(b.dataset.v === 'yes'); }));
  return r === true;
}

/** Asks for a password; resolves to it, or null when cancelled. Never trimmed (DESIGN.md). */
export async function askPassword(heading, message, okLabel, { confirm = false } = {}) {
  return dialog(heading, html`<form class="dlg-form" autocomplete="off">
      <p class="dlg-text">${message}</p>
      <label>Password<input name="p1" type="password" autocomplete="new-password" autofocus required></label>
      ${confirm ? html`<label>Confirm<input name="p2" type="password" autocomplete="new-password" required></label>` : ''}
      <p class="form-err" role="alert"></p>
      <div class="dlg-actions"><button type="button" data-v="no">Cancel</button><button type="submit" class="primary">${okLabel}</button></div>
    </form>`,
  (d, done) => {
    const f = d.querySelector('form');
    d.querySelector('[data-v="no"]').addEventListener('click', () => done(null));
    f.addEventListener('submit', (e) => {
      e.preventDefault();
      const p1 = f.p1.value;
      if (confirm && p1 !== f.p2.value) { f.querySelector('.form-err').textContent = 'The passwords do not match.'; return; }
      done(p1);
    });
  });
}
