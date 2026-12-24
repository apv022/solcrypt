// SolCrypt web UI: the page's controller. It decides which screen shows (setup, unlock, vault),
// draws the sidebar and the item list, routes (#/view/item), and handles the keyboard and the
// events stream. Item details, the editor and the tools live in their own modules; core.js holds
// the state and is the only caller of actions. See core.js for the invariants about secrets.
//
// Selection is single-item. Every item menu (right-click, long press, the row's overflow
// button, the detail pane's More button, the Menu key or Shift+F10) shows the same entries
// (itemMenu in lib.js) for exactly one item, the row it was opened on, which keeps the focus
// and a visible ring while the menu is open. Keyboard focus survives redraws (focusAfter).
import { showIdentity } from '/nostr.js';
import { events, html, render, raw } from '/sol.js';
import { toast, showMenu, contextMenu, closePopover } from '/kit/kit.js';
import { TYPES, typeOf, matchesQuery, inView, folderTree, rowSubtitle, stepIndex, isLocked, relativeTime, opensMenu, focusAfter } from '/lib.js';
import { svg, icon } from '/icons.js';
import { state, hooks, rp, act, fail, wipe, lockNow, watchLock, stopTotp, session } from '/core.js';
import { showSetup, showUnlock } from '/gate.js';
import { drawDetail, loadItem, wireDetail, tileHtml, copyField, trashItems, purgeItems, menuItems } from '/detail.js';
import { openEditor, cancel as cancelEdit } from '/edit.js';
import { drawTool, wireTools, refreshHealth } from '/tools.js';

const $ = (id) => document.getElementById(id);
const $app = $('app');
const phoneQ = matchMedia('(max-width: 760px)');
const TOOLS = [
  { kind: 'generator', label: 'Generator', icon: 'dice' },
  { kind: 'health', label: 'Password health', icon: 'shield' },
  { kind: 'settings', label: 'Settings', icon: 'settings' },
];
const TILE_COLORS = { all: 'gray', fav: 'gold', login: 'blue', note: 'yellow', card: 'green', identity: 'indigo', wallet: 'orange', trash: 'slate' };

// ---------- modes and screens ----------

function setMode(mode) {
  $app.dataset.mode = mode;
  if (mode !== 'vault') $('gate').hidden = false;
}
const isTool = (v = state.view) => TOOLS.some((t) => t.kind === v.kind);
function setScreen(s) { $app.dataset.screen = s; }

// ---------- routing: #/<view>[/<item id>] ----------

function viewKey(v) {
  if (v.kind === 'type') return v.type;
  if (v.kind === 'folder') return 'folder:' + encodeURIComponent(v.name);
  return v.kind;
}
function parseView(k) {
  if (!k) return null;
  if (TYPES.some((t) => t.id === k)) return { kind: 'type', type: k };
  if (k.startsWith('folder:')) { try { return { kind: 'folder', name: decodeURIComponent(k.slice(7)) }; } catch { return null; } }
  if (['all', 'fav', 'trash', 'generator', 'health', 'settings'].includes(k)) return { kind: k };
  return null;
}
function parseHash() {
  const [, k, id] = location.hash.split('/');
  const v = parseView(k);
  return v ? { view: v, sel: id && /^[0-9a-f]{1,32}$/.test(id) ? id : null } : null;
}
function setHash(push) {
  const h = '#/' + viewKey(state.view) + (state.sel && !isTool() ? '/' + state.sel : '');
  if (location.hash === h) return;
  if (push) history.pushState({ rp: 1 }, '', h); else history.replaceState({ rp: 1 }, '', h);
}

/** Shows a view (and optionally an item in it). Nothing while the vault is not open. */
function go(view, sel = null, focus) {
  if ($app.dataset.mode !== 'vault') return;
  if (state.edit) { cancelEdit().then((ok) => { if (ok) go(view, sel, focus); }); return; }
  const changed = viewKey(view) !== viewKey(state.view);
  state.view = view;
  if (changed) { state.query = ''; $('q').value = ''; }
  state.sel = null; state.item = null; state.reveal.clear(); state.totp = null; stopTotp();
  setHash(phoneQ.matches);
  setScreen(isTool() ? 'tool' : 'list');
  if (sel) select(sel); else draw();
  if (isTool()) drawTool(focus);
  if (!phoneQ.matches && !isTool()) $('rows').focus({ preventScroll: true });
}

/**
 * Selects an item (null clears); shows it in the detail pane. Resolves when the item is loaded.
 * Nothing while the vault is not open: an action that finishes after a lock (a save, a delete)
 * must not select anything in the next session.
 */
function select(id, { reload = false, push = phoneQ.matches } = {}) {
  if ($app.dataset.mode !== 'vault') return Promise.resolve();
  if (state.edit) return cancelEdit().then((ok) => (ok ? select(id, { reload, push }) : undefined));
  const same = id === state.sel;
  state.sel = id;
  if (!same) { state.item = null; state.reveal.clear(); state.totp = null; stopTotp(); }
  setHash(push && !!id && !same);
  if (id) setScreen('detail'); else if (!isTool()) setScreen('list');
  drawList();
  if (id && (!same || reload || !state.item)) return loadItem(id);
  drawDetail();
  return Promise.resolve();
}

function back() {
  if (history.state?.rp && phoneQ.matches) { history.back(); return; }
  if (state.sel) { select(null); return; }
  setScreen('side');
}
addEventListener('popstate', () => {
  if ($app.dataset.mode !== 'vault') return; // locked: the next unlock starts from the view alone
  if (state.edit) { state.edit = null; }
  const r = parseHash();
  if (!r) { if (phoneQ.matches) setScreen('side'); return; }
  const viewChanged = viewKey(r.view) !== viewKey(state.view);
  state.view = r.view;
  if (viewChanged) { state.query = ''; $('q').value = ''; }
  if (r.sel !== state.sel) { state.sel = r.sel; state.item = null; state.reveal.clear(); state.totp = null; stopTotp(); if (r.sel) loadItem(r.sel); }
  setScreen(isTool() ? 'tool' : r.sel ? 'detail' : 'list');
  draw();
  if (isTool()) drawTool();
});

function viewTitle(v = state.view) {
  switch (v.kind) {
    case 'all': return 'All items';
    case 'fav': return 'Favourites';
    case 'type': return typeOf(v.type).plural;
    case 'folder': return v.name.split('/').pop();
    case 'trash': return 'Trash';
    default: return TOOLS.find((t) => t.kind === v.kind)?.label || '';
  }
}

// ---------- data ----------

const byName = (a, b) => (b.fav ? 1 : 0) - (a.fav ? 1 : 0) || String(a.name).localeCompare(String(b.name), undefined, { sensitivity: 'base' });
let refreshing = null, again = false;
/** Reloads the list, the trash and the health report (one at a time; calls meanwhile share one more). */
async function refresh() {
  if ($app.dataset.mode !== 'vault') return;
  if (refreshing) { again = true; return refreshing; }
  refreshing = (async () => {
    const alive = session.guard();
    try {
      const [rows, trash, identities] = await Promise.all([rp('list', {}), rp('list', { trash: true }),
        rp('nostr', {op:'identities'}).catch(() => [])]);
      if (!alive()) return; // locked or switched meanwhile: these rows belong to another session
      state.identities = Array.isArray(identities) ? identities : [];
      for (const d of document.querySelectorAll('sol-dialog[data-signer]')) {
        if (!state.identities.some(k => k.Hex === d.dataset.signer)) d.close();
      }
      state.rows = (rows || []).filter((r) => !r.trashed).sort(byName);
      state.trash = (trash || []).sort((a, b) => (b.trashed || 0) - (a.trashed || 0));
      state.loaded = true;
      // Settings can open before the first list response. Keep the counters
      // current without replacing an in-progress form or desktop approval.
      if (state.view.kind === 'settings' && $('settings-items') && $('settings-trash')) {
        $('settings-items').textContent = String(state.rows.length);
        $('settings-trash').textContent = String(state.trash.length);
      }
      const row = state.rows.find((r) => r.id === state.sel) || state.trash.find((r) => r.id === state.sel);
      if (state.sel && !row && !state.edit) { state.sel = null; state.item = null; setHash(false); if (phoneQ.matches && $app.dataset.screen === 'detail') setScreen('list'); }
      draw();
      if (row && state.item && !state.edit && (row.updated !== state.item.updated || !!row.trashed !== !!state.item.trashed)) loadItem(row.id, { quiet: true });
      refreshHealth();
    } catch (e) { if (alive()) fail(e); }
  })();
  await refreshing;
  refreshing = null;
  if (again) { again = false; await refresh(); }
}

let evTimer = 0;
let stopEvents = null;
function listen() {
  if (stopEvents) return;
  // Entries of the vault and keys feeds arrive here (from this device or another): no polling.
  stopEvents = events({}, (ev) => {
    if (ev.type !== 'entry' && ev.type !== 'feed') return;
    clearTimeout(evTimer);
    evTimer = setTimeout(refresh, 120);
  }, () => { /* EventSource reconnects by itself */ });
}

// ---------- drawing ----------

function draw() {
  if ($app.dataset.mode !== 'vault') return;
  drawSide();
  drawList();
  if (!isTool()) drawDetail();
  $app.toggleAttribute('data-tool', isTool());
}

function showsIdentities(v) {
  return v.kind === 'all' || (v.kind === 'type' && v.type === 'identity');
}

function count(v) {
  if (v.kind === 'trash') return state.trash.length;
  return state.rows.filter((r) => inView(r, v)).length + (showsIdentities(v) ? state.identities.length : 0);
}

function drawSide() {
  const cur = viewKey(state.view);
  const tiles = [{ kind: 'all', label: 'All', icon: 'tray', key: 'all' }, { kind: 'fav', label: 'Favourites', icon: 'star', key: 'fav' },
    ...TYPES.map((t) => ({ kind: 'type', type: t.id, label: t.plural, icon: t.icon, key: t.id })), { kind: 'trash', label: 'Trash', icon: 'trash', key: 'trash' }];
  render($('tiles'), html`${tiles.map((t) => html`<button type="button" class="tile-btn" role="listitem" data-view="${viewKey(t)}" data-color="${TILE_COLORS[t.key]}" aria-current="${cur === viewKey(t)}">
    <span class="tile-top"><span class="disc">${icon(t.icon, 16)}</span><span class="n">${state.loaded ? count(t) : ''}</span></span><span class="tile-name">${t.label}</span></button>`)}`);
  const folders = folderTree(state.rows);
  $('folders-title').hidden = !folders.length;
  render($('folders'), html`${folders.map((f) => html`<button type="button" class="nav-item fold" data-view="${viewKey({ kind: 'folder', name: f.name })}" data-depth="${Math.min(f.depth, 4)}" aria-current="${cur === viewKey({ kind: 'folder', name: f.name }) ? 'page' : 'false'}" title="${f.name}">
    <sol-icon name="folder"></sol-icon><span class="grow nav-label-text">${f.label}</span><span class="nav-count">${f.count}</span></button>`)}`);
  const h = state.health;
  const issues = h ? new Set([...(h.weak || []), ...(h.reused || []).flat(), ...(h.old || [])]).size : 0;
  render($('tools'), html`${TOOLS.map((t) => html`<button type="button" class="nav-item" data-view="${t.kind}" aria-current="${cur === t.kind ? 'page' : 'false'}">
    ${icon(t.icon, 18)}<span class="grow">${t.label}</span>${t.kind === 'health' && issues ? html`<span class="badge warn">${issues}</span>` : ''}</button>`)}`);
}

function visibleRows() {
  const src = state.view.kind === 'trash' ? state.trash : state.rows.filter((r) => inView(r, state.view));
  return state.query ? src.filter((r) => matchesQuery(r, state.query)) : src;
}

function drawList() {
  if (isTool()) return;
  const v = state.view;
  const rows = visibleRows();
  $('list-title').textContent = state.query ? 'Search' : viewTitle();
  $('back-side').hidden = false;
  render($('list-actions'), v.kind === 'trash'
    ? (state.trash.length ? html`<button type="button" class="plain danger-text" data-list="empty">Empty</button>` : html``)
    : html`<button type="button" class="ghost icon-btn" data-list="new" aria-label="New item (N)" title="New item (N)"><sol-icon name="plus"></sol-icon></button>`);
  // The list is redrawn from scratch, so a focused row would lose the focus: remember it and
  // give it back to the same row, or to the one now in its place (filtered out, deleted).
  const box = $('rows');
  const before = [...box.querySelectorAll('.row')].map((n) => n.dataset.id);
  const active = document.activeElement;
  let hadFocus = box.contains(active) ? (active.closest('.row')?.dataset.id || '') : null;
  if (menuFor && !rows.some((r) => r.id === menuFor.id) && !(menuFor.detail && menuFor.id === state.sel)) {
    // The item a menu is open on left the list (deleted, filtered, synced away): close the
    // menu, and give its focus to the row now in that item's place.
    const gone = menuFor;
    closePopover();
    if (!gone.detail && hadFocus === null) hadFocus = gone.id;
  }
  if (!state.loaded) { render(box, html``); return; }
  const identities = showsIdentities(v) ? state.identities.filter(k =>
    ('nostr identity ' + k.Npub + ' ' + k.Hex).includes(state.query.trim().toLowerCase())) : [];
  const total = rows.length + identities.length;
  if (!total) {
    render(box, html`<div class="empty">${emptyState(v)}</div>`);
    if (hadFocus !== null) box.focus({ preventScroll: true });
    return;
  }
  const ids = rows.map((r) => r.id);
  const focusId = hadFocus !== null ? focusAfter(before, ids, hadFocus || state.sel)
    : ids.includes(lastFocus) ? lastFocus : ids.includes(state.sel) ? state.sel : ids[0];
  render(box, html`<p class="list-count">${total === 1 ? '1 item' : total + ' items'}${state.query ? html` matching “${state.query}”` : ''}</p>
    ${identities.map(k => html`<button type="button" class="ghost signer-entry" data-signer-key="${k.Hex}">
      <sol-icon name="key"></sol-icon><span class="row-text"><span class="row-title">Nostr identity</span>
      <span class="row-sub">${k.Npub}</span></span></button>`)}
    ${rows.map((r) => html`<div class="row" role="option" data-id="${r.id}" aria-selected="${r.id === state.sel}" aria-haspopup="menu" tabindex="${r.id === focusId ? 0 : -1}">
    ${tileHtml(r, 'm')}
    <span class="row-text"><span class="row-title">${r.name || 'Untitled'}</span><span class="row-sub">${v.kind === 'trash' ? `Deleted ${relativeTime(r.trashed)}` : rowSubtitle(r)}</span></span>
    <span class="row-marks">${r.has_totp ? html`<span title="Has a one-time code">${svg('timer', 15)}</span>` : ''}${r.fav && v.kind !== 'fav' ? html`<span class="fav-mark" title="Favourite"><sol-icon name="star"></sol-icon></span>` : ''}</span>
    <button type="button" class="ghost icon-btn row-more" data-row-more tabindex="-1" aria-label="More actions for ${r.name || 'Untitled'}" title="More actions"><sol-icon name="more"></sol-icon></button>
  </div>`)}`);
  if (menuFor && !menuFor.detail) box.querySelector(`.row[data-id="${CSS.escape(menuFor.id)}"]`)?.setAttribute('data-menu', '');
  const sel = box.querySelector('[aria-selected="true"]');
  if (sel) sel.scrollIntoView({ block: 'nearest' });
  if (hadFocus !== null) {
    const n = focusId && box.querySelector(`.row[data-id="${CSS.escape(focusId)}"]`);
    if (n) lastFocus = focusId;
    if (n) { n.focus({ preventScroll: true }); n.scrollIntoView({ block: 'nearest' }); } else box.focus({ preventScroll: true });
  }
}

// ---------- the item menu (one item at a time) ----------

let menuFor = null;   // {id, detail, node} while an item menu is open
let lastFocus = null; // the row that last had the focus (the list's one tab stop)
let kbdMenuAt = 0;    // when the keyboard last opened a menu (the browser may follow with contextmenu)
const rowNode = (id) => $('rows').querySelector(`.row[data-id="${CSS.escape(id)}"]`);

/** Makes `id`'s row the list's one tab stop (roving tabindex) and focuses it. */
function focusRow(id) {
  const n = id && rowNode(id);
  if (!n) return false;
  for (const r of $('rows').querySelectorAll('.row[tabindex="0"]')) if (r !== n) r.tabIndex = -1;
  n.tabIndex = 0; lastFocus = id;
  n.focus({ preventScroll: true });
  return true;
}

/**
 * Opens item `id`'s menu at `pos` ({x, y} or {anchor, placement}). The row is focused first, so
 * the menu gives the focus back to it, and marked (data-menu) so it is clear which item the
 * menu acts on, whatever is selected. Closing, a lock, or the row leaving the list ends it.
 */
function openMenu(id, pos, { detail = false } = {}) {
  if ($app.dataset.mode !== 'vault' || state.edit) return;
  const items = menuItems(id, session.guard());
  if (!items.length) return;
  if (!detail) focusRow(id);
  showMenu(items, pos);
  const node = document.querySelector('body > .menu');
  menuFor = { id, detail, node };
  if (!detail) rowNode(id)?.setAttribute('data-menu', '');
  // kit menus have no close callback: watch for the node leaving the page.
  const obs = new MutationObserver(() => {
    if (node?.isConnected) return;
    obs.disconnect();
    if (menuFor?.node !== node) return;
    menuFor = null;
    for (const r of $('rows').querySelectorAll('.row[data-menu]')) r.removeAttribute('data-menu');
    // The row it was opened on was redrawn meanwhile: put the focus back on its new node.
    if (!detail && (document.activeElement === document.body || !document.activeElement)) focusRow(id);
  });
  obs.observe(document.body, { childList: true });
}
hooks.openMenu = (id, pos) => openMenu(id, pos, { detail: true });

function emptyState(v) {
  if (state.query) return html`<sol-icon name="search"></sol-icon><h3>No results</h3><p>Nothing matches “${state.query}”${v.kind !== 'all' ? ` in ${viewTitle()}` : ''}.</p>${v.kind !== 'all' ? html`<button type="button" class="tinted" data-list="search-all">Search all items</button>` : ''}`;
  if (v.kind === 'trash') return html`<sol-icon name="trash"></sol-icon><h3>Trash is empty</h3><p>Items you delete stay here until you empty the Trash.</p>`;
  if (v.kind === 'fav') return html`<sol-icon name="star"></sol-icon><h3>No favourites</h3><p>Star the items you use most and they show up here, and first in every list.</p>`;
  if (v.kind === 'folder') return html`<sol-icon name="folder"></sol-icon><h3>Empty folder</h3>`;
  const t = v.kind === 'type' ? typeOf(v.type) : null;
  return html`${svg(t ? t.icon : 'solcrypt', 40, 'empty-ico')}<h3>${t ? `No ${t.plural.toLowerCase()} yet` : 'Your vault is empty'}</h3><p>${t ? `Add your first ${t.label.toLowerCase()}.` : 'Add a login, a card, a note or a wallet, or import from another password manager.'}</p>
    <button type="button" class="primary" data-list="new">${t ? `New ${t.label.toLowerCase()}` : 'New item'}</button>${t ? '' : html` <button type="button" data-list="import">Import…</button>`}`;
}

// ---------- new and edit ----------

function newItem(anchor) {
  if (state.view.kind === 'type') { startNew(state.view.type); return; }
  const entries = TYPES.map((t) => ({ label: t.label, icon: { login: 'user', note: 'file', card: 'tag', identity: 'people', wallet: 'storage' }[t.id], onSelect: () => startNew(t.id) }));
  entries.push({ label: 'New Nostr identity', icon: 'key', onSelect: () => go({ kind: 'settings' }, null, 'nostr-create') });
  showMenu(entries, { anchor, placement: phoneQ.matches ? 'bottom-end' : 'bottom' });
}
function startNew(type) {
  if (state.edit) return;
  if (isTool() || state.view.kind === 'trash') { state.view = { kind: 'all' }; setHash(false); }
  state.sel = null; state.item = null; stopTotp();
  $app.toggleAttribute('data-tool', false);
  drawSide(); drawList();
  if (phoneQ.matches) { history.pushState({ rp: 1 }, '', location.hash); }
  setScreen('detail');
  openEditor(type);
}
function edit() {
  if (!state.item || state.item.trashed || state.edit) return;
  openEditor(state.item.type, state.item.id);
}

// ---------- lock / unlock ----------

let gateShown = '';
/**
 * The vault locked (or was never open here): wipe everything (menus, details, selection,
 * search, secrets; see core.js wipe) and show the unlock screen. The address keeps the view but
 * not the item, so unlocking again starts with nothing selected.
 */
function showLocked() {
  if (gateShown === 'unlock') return;
  gateShown = 'unlock';
  wipe();
  menuFor = null;
  if (state.status) state.status.locked = true;
  setMode('locked');
  setHash(false);
  showUnlock(onUnlocked);
}

let entering = false;
async function onUnlocked() {
  // Both the unlock form and the live lock state (unlocked here or by another client) land
  // here, in either order: enter the vault once.
  if (entering || $app.dataset.mode === 'vault') return;
  entering = true;
  gateShown = '';
  // A new unlocked session: anything still on its way from an earlier one is dropped. If the
  // vault locks again while this awaits (hooks.lockState bumps the session), stay locked.
  session.bump();
  const alive = session.guard();
  try { state.status = await rp('status'); } catch (e) { fail(e); } finally { entering = false; }
  if (!alive()) { showLocked(); return; }
  if ($app.dataset.mode === 'vault') return;
  $('gate').replaceChildren();
  setMode('vault');
  const r = parseHash();
  if (r) { state.view = r.view; state.sel = r.sel; } // after a lock the address holds no item
  setScreen(phoneQ.matches ? (r ? (isTool() ? 'tool' : r.sel ? 'detail' : 'list') : 'side') : isTool() ? 'tool' : 'list');
  draw();
  if (isTool()) drawTool();
  listen();
  await refresh();
  if (!alive()) return;
  if (state.sel) loadItem(state.sel);
  if (!phoneQ.matches && !isTool()) $('q').focus();
}

// ---------- wiring ----------

hooks.draw = draw;
hooks.locked = showLocked;
hooks.select = (id, o) => select(id, { ...o, push: false });
hooks.focusRow = (id) => { if (!phoneQ.matches) focusRow(id); };
hooks.refresh = refresh;
hooks.back = back;
hooks.edit = edit;
hooks.newItem = newItem;
hooks.go = go;
hooks.viewTitle = () => viewTitle();
hooks.toast = (m, kind) => toast(m, kind ? { kind } : undefined);
// The app's live lock state (/lockstate): locked wipes the vault screen; unlocked by another
// client (the extension, sol do) while this page shows the unlock screen opens the vault.
hooks.lockState = (s) => {
  const mode = $app.dataset.mode;
  if (s.locked) { if (mode === 'vault') showLocked(); else if (entering) session.bump(); }
  else if (mode === 'locked' && gateShown === 'unlock') onUnlocked();
};
hooks.defaultFolder = () => (state.view.kind === 'folder' ? state.view.name : '');
hooks.openItem = (id) => go({ kind: 'all' }, id);

$('side').addEventListener('click', (e) => {
  const v = e.target.closest('[data-view]');
  if (v) { const view = parseView(v.dataset.view); if (view) go(view); }
});
$('lock').addEventListener('click', () => lockNow());
$('new').addEventListener('click', (e) => newItem(e.currentTarget));
$('back-side').addEventListener('click', () => back());
$('listpane').addEventListener('click', async (e) => {
  const b = e.target.closest('[data-list]');
  if (b) {
    const k = b.dataset.list;
    if (k === 'new') newItem(b);
    if (k === 'import') go({ kind: 'settings' }, null, 'import');
    if (k === 'search-all') { const q = state.query; go({ kind: 'all' }); state.query = q; $('q').value = q; drawList(); }
    if (k === 'empty' && state.trash.length) {
      const { confirmBox } = await import('/core.js');
      if (await confirmBox('Empty the Trash?', `${state.trash.length === 1 ? 'One item' : state.trash.length + ' items'} will be deleted from all your devices. This can't be undone.`, 'Empty Trash', { danger: true })) {
        const r = await act('purge', { all_trash: true });
        if (r) toast(`Deleted ${r.purged} item${r.purged === 1 ? '' : 's'}`);
        if (state.view.kind === 'trash') select(null);
        refresh();
      }
    }
    return;
  }
  const signer = e.target.closest('[data-signer-key]');
  if (signer) { showIdentity(signer.dataset.signerKey); return; }
  const more = e.target.closest('[data-row-more]');
  if (more) {
    const id = more.closest('.row')?.dataset.id;
    if (id) openMenu(id, { anchor: more, placement: 'bottom-end' });
    return;
  }
  const row = e.target.closest('.row');
  if (row) select(row.dataset.id);
});
$('rows').addEventListener('focusin', (e) => {
  const row = e.target.closest?.('.row');
  if (row && row.tabIndex !== 0) focusRow(row.dataset.id); else if (row) lastFocus = row.dataset.id;
});

// Right-click and long press (kit's contextMenu does the touch timing). The menu is ours, so
// build() opens it and returns nothing for kit to show. A contextmenu event right after the
// keyboard opened the menu is the browser's echo of the same key, not a second request.
contextMenu($('rows'), (ev) => {
  const row = ev.target.closest?.('.row');
  if (!row) return [];
  if (performance.now() - kbdMenuAt < 600 && menuFor?.id === row.dataset.id) return [];
  if (ev.type === 'contextmenu' && !ev.clientX && !ev.clientY) openMenu(row.dataset.id, { anchor: row, placement: 'bottom-end' });
  else openMenu(row.dataset.id, { x: ev.clientX, y: ev.clientY });
  return [];
});

let searchT = 0;
$('q').addEventListener('input', () => {
  clearTimeout(searchT);
  searchT = setTimeout(() => { state.query = $('q').value.trim(); drawList(); }, 40);
});

/** Moves the selection with the arrow keys (from the search field or the list). */
function step(key) {
  const rows = visibleRows();
  const i = rows.findIndex((r) => r.id === state.sel);
  const n = stepIndex(i, rows.length, key);
  if (n < 0 || n === i) return;
  select(rows[n].id, { push: false });
  return rows[n].id;
}

document.addEventListener('keydown', (e) => {
  if ($app.dataset.mode !== 'vault') return;
  const mod = e.ctrlKey || e.metaKey;
  if (mod && !e.shiftKey && !e.altKey && (e.key === 'l' || e.key === 'L')) { e.preventDefault(); lockNow(); return; }
  if (document.querySelector('sol-dialog dialog[open], .menu')) return;
  const t = e.target;
  if (t.closest?.('[data-signer-key]')) return;
  const typing = /INPUT|TEXTAREA|SELECT/.test(t.tagName) || t.isContentEditable;
  if (t.id === 'q') {
    if (e.key === '/' && !t.value) { e.preventDefault(); return; } // already searching
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); const id = step(e.key); if (id && phoneQ.matches) return; }
    else if (e.key === 'Enter') { e.preventDefault(); const first = visibleRows()[0]; if (first) { select(state.sel || first.id); $('rows').querySelector('[aria-selected="true"]')?.focus(); } }
    else if (e.key === 'Escape') { e.preventDefault(); if (t.value) { t.value = ''; state.query = ''; drawList(); } else t.blur(); }
    return;
  }
  if (typing || state.edit) return;
  if (opensMenu(e)) {
    // The keyboard way into the item menu: on a focused row, that row's; in the detail pane,
    // the selected item's (the same menu as its More button).
    const row = t.closest?.('.row');
    const id = row?.dataset.id || ($('detail').contains(t) || t === document.body ? state.sel : null);
    if (!id) return;
    e.preventDefault();
    kbdMenuAt = performance.now();
    const more = !row && $('detail').querySelector('[data-act="more"]');
    if (row) openMenu(id, { anchor: row, placement: 'bottom-end' });
    else if (more) openMenu(id, { anchor: more, placement: 'bottom-end' }, { detail: true });
    return;
  }
  if (mod && (e.key === 'c' || e.key === 'C') && state.item && !getSelection()?.toString()) {
    const k = e.altKey ? 'code' : e.shiftKey ? 'user' : 'pass';
    if (copyField(k)) e.preventDefault();
    return;
  }
  if (mod || e.altKey) return;
  if (e.key === '/') { e.preventDefault(); if (isTool()) go({ kind: 'all' }); $('q').focus(); $('q').select(); return; }
  if (isTool()) return;
  if (e.key === 'n' || e.key === 'N') { e.preventDefault(); newItem($('new')); return; }
  if ((e.key === 'e' || e.key === 'E') && state.item) { e.preventDefault(); edit(); return; }
  if (['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key) && (t === document.body || $('rows').contains(t) || $('listpane').contains(t) || $('detail').contains(t))) {
    e.preventDefault();
    step(e.key);
    $('rows').querySelector('[aria-selected="true"]')?.focus({ preventScroll: true });
    return;
  }
  if (e.key === 'Enter' && t.classList?.contains('row')) { e.preventDefault(); select(t.dataset.id, { reload: false }); return; }
  if (e.key === 'Escape' && phoneQ.matches && $app.dataset.screen === 'detail') { back(); }
  if ((e.key === 'Delete' || e.key === 'Backspace') && t.classList?.contains('row')) {
    // The focused row, which is the one the person sees ringed (it is also the selected one
    // after arrow keys, but not after a menu or Tab put the focus elsewhere).
    e.preventDefault();
    const id = t.dataset.id;
    if (state.view.kind === 'trash') purgeItems([id]); else trashItems([id]);
  }
});

// Coming back to the page: a single status check (the app may have auto-locked meanwhile).
document.addEventListener('visibilitychange', async () => {
  if (document.visibilityState !== 'visible' || $app.dataset.mode !== 'vault') return;
  try { const s = await rp('status'); state.status = s; if (s.locked) showLocked(); } catch (e) { if (!isLocked(e)) fail(e); }
});

phoneQ.addEventListener('change', () => {
  if ($app.dataset.mode !== 'vault') return;
  setScreen(isTool() ? 'tool' : state.sel || state.edit ? 'detail' : phoneQ.matches ? 'list' : 'list');
});

wireDetail();
wireTools();

// ---------- start ----------

async function boot() {
  let st;
  try { st = await rp('status'); } catch (e) {
    if (isLocked(e)) return;
    render($('gate'), html`<div class="gate-card"><div class="gate-icon"><img src="/icon.svg" alt="" width="72" height="72"></div><h1>SolCrypt is not reachable</h1><p class="gate-sub">${e?.message || String(e)}</p><button class="primary large wide" type="button" id="retry">Try again</button></div>`);
    setMode('error');
    $('retry').addEventListener('click', boot);
    return;
  }
  state.status = st;
  watchLock();
  if (!st.initialized) { setMode('setup'); showSetup(onUnlocked); return; }
  if (st.locked) { showLocked(); return; }
  onUnlocked();
}
boot();
