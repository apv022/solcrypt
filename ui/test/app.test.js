// End-to-end tests of the web UI's item menus, focus and lock state: the real ui/index.html and
// app.js in an iframe (app.html) against a fake app (fakesol.js). Every vault item is synthetic.
// Test names never contain secrets.
import { test, assert } from '/kit/testing.js';
import { PASSWORD } from './fakesol.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(fn, what, ms = 4000) {
  const t0 = performance.now();
  for (;;) {
    const v = fn();
    if (v) return v;
    if (performance.now() - t0 > ms) throw new Error('timed out waiting for ' + what);
    await sleep(15);
  }
}

/** Opens the fixture at a viewport size; resolves to helpers around its window. */
async function openApp({ width = 1100, height = 760 } = {}) {
  const f = document.createElement('iframe');
  f.style.width = width + 'px';
  f.style.height = height + 'px';
  f.style.border = '0';
  f.src = 'app.html';
  document.body.append(f);
  await until(() => f.contentWindow?.appReady, 'the app to load', 8000);
  const win = f.contentWindow, doc = win.document;
  return {
    win, doc, fake: win.fake,
    $: (s) => doc.querySelector(s),
    $$: (s) => [...doc.querySelectorAll(s)],
    mode: () => doc.getElementById('app').dataset.mode,
    row: (id) => doc.querySelector(`#rows .row[data-id="${id}"]`),
    close: () => f.remove(),
  };
}

async function unlock(a) {
  const form = await until(() => a.$('#unlock'), 'the unlock screen');
  form.elements.pw.value = PASSWORD;
  form.requestSubmit();
  await until(() => a.mode() === 'vault' && a.$$('#rows .row').length, 'the vault list');
}

async function lockFromApp(a) {
  a.fake.lock(); // the app auto-locked (or another client locked it): /lockstate says so
  await until(() => a.mode() === 'locked' && a.$('#unlock'), 'the unlock screen after a lock');
}

const key = (a, el, k, opts = {}) => el.dispatchEvent(new a.win.KeyboardEvent('keydown', { key: k, bubbles: true, cancelable: true, ...opts }));
const menu = (a) => a.$('body > .menu');
const labels = (a) => [...(menu(a)?.querySelectorAll('[role="menuitem"]') || [])].map((b) => b.textContent.trim());
const pick = (a, label) => [...menu(a).querySelectorAll('[role="menuitem"]')].find((b) => b.textContent.trim() === label).click();
async function closeMenu(a) {
  key(a, a.doc.activeElement || a.doc.body, 'Escape');
  await until(() => !menu(a), 'the menu to close');
  await sleep(0); // the MutationObserver that tidies up after a menu
}
function rightClick(a, el) {
  const r = el.getBoundingClientRect();
  const e = new a.win.MouseEvent('contextmenu', { bubbles: true, cancelable: true, button: 2, clientX: r.left + 20, clientY: r.top + 10 });
  el.dispatchEvent(e);
  return e;
}
async function focusAndSelect(a, id) {
  a.row(id).focus();
  a.row(id).click();
  await until(() => a.row(id)?.getAttribute('aria-selected') === 'true' && a.$('#detail [data-act="edit"]:not([disabled])'), 'the item to load');
  a.row(id).focus();
}
const selectedIds = (a) => a.$$('#rows .row[aria-selected="true"]').map((r) => r.dataset.id);

const LOGIN_TOTP = ['Copy username', 'Copy password', 'Copy code', 'Edit', 'Add to Favourites', 'Move to Trash'];
const LOGIN = ['Copy username', 'Copy password', 'Edit', 'Add to Favourites', 'Move to Trash'];

test('app: arrow keys move one selection and the focus; the Menu key and Shift+F10 open the focused row\'s menu', async () => {
  const a = await openApp();
  try {
    await unlock(a);
    assert.equal(a.$$('#rows .row[tabindex="0"]').length, 1, 'the list is one tab stop');
    const q = a.$('#q');
    key(a, q, 'ArrowDown');
    await until(() => selectedIds(a)[0] === 'a1', 'the first row selected');
    key(a, q, 'Enter');
    await until(() => a.doc.activeElement === a.row('a1'), 'the focus on the selected row');
    key(a, a.row('a1'), 'ArrowDown');
    await until(() => a.doc.activeElement === a.row('b2'), 'the focus on the next row');
    assert.deepEqual(selectedIds(a), ['b2'], 'single selection');
    assert.equal(a.$$('#rows .row[tabindex="0"]').length, 1);

    key(a, a.row('b2'), 'ContextMenu');
    await until(() => menu(a), 'the menu');
    assert.deepEqual(labels(a), LOGIN);
    assert.ok(a.row('b2').hasAttribute('data-menu'), 'the row the menu acts on is marked');
    assert.ok(menu(a).contains(a.doc.activeElement), 'the focus is in the menu');
    await closeMenu(a);
    assert.equal(a.doc.activeElement, a.row('b2'), 'the focus goes back to the row');
    assert.ok(!a.row('b2').hasAttribute('data-menu'));

    key(a, a.row('b2'), 'F10', { shiftKey: true });
    await until(() => menu(a), 'the menu from Shift+F10');
    assert.deepEqual(labels(a), LOGIN);
    await closeMenu(a);
  } finally { a.close(); }
});

test('app: right-click, the row overflow, the detail More button and the keyboard show the same entries', async () => {
  const a = await openApp();
  try {
    await unlock(a);
    const e = rightClick(a, a.row('a1').querySelector('.row-title'));
    assert.ok(e.defaultPrevented);
    await until(() => menu(a), 'the right-click menu');
    assert.deepEqual(labels(a), LOGIN_TOTP);
    assert.equal(a.doc.activeElement?.closest?.('.menu'), menu(a));
    await closeMenu(a);
    assert.equal(a.doc.activeElement, a.row('a1'), 'right-click focuses the row it acts on');
    assert.deepEqual(selectedIds(a), [], 'a menu does not change the selection');

    a.row('a1').querySelector('[data-row-more]').click();
    await until(() => menu(a), 'the overflow menu');
    assert.deepEqual(labels(a), LOGIN_TOTP);
    assert.deepEqual(selectedIds(a), []);
    await closeMenu(a);

    await focusAndSelect(a, 'a1');
    a.$('#detail [data-act="more"]').click();
    await until(() => menu(a), 'the detail More menu');
    assert.deepEqual(labels(a), LOGIN_TOTP);
    await closeMenu(a);

    a.$('#detail [data-act="edit"]').focus();
    key(a, a.doc.activeElement, 'ContextMenu');
    await until(() => menu(a), 'the keyboard menu in the detail pane');
    assert.deepEqual(labels(a), LOGIN_TOTP);
    await closeMenu(a);

    // Another row's menu acts on that row, not on the selected one.
    rightClick(a, a.row('c3'));
    await until(() => menu(a), 'the note menu');
    assert.deepEqual(labels(a), ['Edit', 'Add to Favourites', 'Move to Trash']);
    assert.ok(a.row('c3').hasAttribute('data-menu') && !a.row('a1').hasAttribute('data-menu'));
    await closeMenu(a);
  } finally { a.close(); }
});

test('app: a lock while a menu is open closes it and clears the selection, details and search', async () => {
  const a = await openApp();
  try {
    await unlock(a);
    await focusAndSelect(a, 'a1');
    a.$('#q').value = 'example';
    a.$('#q').dispatchEvent(new a.win.Event('input'));
    await until(() => a.$('#list-title').textContent === 'Search', 'the search');
    rightClick(a, a.row('a1'));
    await until(() => menu(a), 'the menu');
    await lockFromApp(a);
    assert.ok(!menu(a), 'the menu is closed');
    assert.equal(a.$('#detail').childElementCount, 0, 'the details are gone');
    assert.equal(a.$$('#rows .row').length, 0, 'the list is gone');
    assert.equal(a.$('#q').value, '', 'the search is cleared');
    assert.ok(!a.win.location.hash.includes('a1'), 'the address no longer names the item');
    assert.ok(!a.doc.body.textContent.includes('Alpha example'), 'no item name on the unlock screen');

    await unlock(a);
    assert.deepEqual(selectedIds(a), [], 'nothing selected after unlocking');
    await until(() => a.$('#detail .d-empty'), 'the empty detail pane');
  } finally { a.close(); }
});

test('app: a lock while a copy is on its way copies nothing; without a lock the copy happens', async () => {
  const a = await openApp();
  try {
    await unlock(a);
    a.fake.hold('get');
    rightClick(a, a.row('b2'));
    await until(() => menu(a), 'the menu');
    pick(a, 'Copy password');
    await until(() => a.fake.pending('get') === 1, 'the item request');
    await lockFromApp(a);
    a.fake.release('get');
    await sleep(150);
    assert.equal(a.fake.clip.length, 0, 'nothing reached the clipboard');

    await unlock(a);
    a.fake.hold('get');
    rightClick(a, a.row('b2'));
    await until(() => menu(a), 'the menu again');
    pick(a, 'Copy password');
    await until(() => a.fake.pending('get') === 1, 'the item request again');
    a.fake.release('get');
    await until(() => a.fake.clip.length === 1, 'the copy');
    assert.equal(a.fake.clip[0], a.fake.item('b2').pass);

    // A vault switch under the answer: locked and unlocked again before it arrives (the row is
    // listed again by then, so only the session tells the two apart).
    a.fake.hold('get');
    rightClick(a, a.row('b2'));
    await until(() => menu(a), 'the menu a third time');
    pick(a, 'Copy password');
    await until(() => a.fake.pending('get') === 1, 'the item request a third time');
    await lockFromApp(a);
    await unlock(a);
    a.fake.release('get');
    await sleep(150);
    assert.equal(a.fake.clip.length, 1, 'the answer from the earlier session was not copied');
  } finally { a.close(); }
});

test('app: an item answer that arrives after a lock, or after unlocking again, is dropped', async () => {
  const a = await openApp();
  try {
    await unlock(a);
    a.fake.hold('get');
    a.row('a1').click();
    await until(() => a.fake.pending('get') === 1, 'the item request');
    await lockFromApp(a);
    a.fake.release('get');
    await sleep(100);
    assert.equal(a.$('#detail').childElementCount, 0, 'nothing drawn while locked');

    // The vault switches under a pending answer: lock and unlock again before it arrives.
    a.fake.hold('get');
    await unlock(a);
    a.row('a1').click();
    await until(() => a.fake.pending('get') === 1, 'the second item request');
    await lockFromApp(a);
    await unlock(a);
    const codes = a.fake.calls.filter((c) => c === 'totp').length;
    a.fake.release('get');
    await sleep(150);
    assert.equal(a.fake.calls.filter((c) => c === 'totp').length, codes, 'the old answer started nothing (no code fetched for it)');
    assert.deepEqual(selectedIds(a), [], 'nothing selected in the new session');
    assert.ok(a.$('#detail .d-empty'), 'the detail pane is empty');
    assert.ok(!a.$('#detail').textContent.includes('alpha-user'), 'no field of the old answer');
  } finally { a.close(); }
});

test('app: deleting, filtering or a sync removing the focused row keeps the focus in the list', async () => {
  const a = await openApp();
  try {
    await unlock(a);
    await focusAndSelect(a, 'b2');
    key(a, a.row('b2'), 'Delete');
    await until(() => !a.row('b2'), 'the row to go');
    assert.ok(a.fake.item('b2').trashed, 'moved to the Trash');
    assert.equal(a.doc.activeElement, a.row('c3'), 'the focus moves to the next row');
    assert.deepEqual(selectedIds(a), []);

    // Another device deletes the focused row.
    a.fake.removeRemote('c3');
    await until(() => !a.row('c3'), 'the synced removal');
    assert.equal(a.doc.activeElement, a.row('d4'), 'the focus moves to the row now in its place');

    // The row a menu is open on goes away: the menu closes with it.
    rightClick(a, a.row('d4'));
    await until(() => menu(a), 'the menu');
    a.fake.removeRemote('d4');
    await until(() => !a.row('d4') && !menu(a), 'the menu to close with its row');
    assert.equal(a.doc.activeElement, a.row('a1'), 'the focus goes to the row now in its place');

    // Filtering: the selection follows the arrow keys among what is listed, one at a time.
    const q = a.$('#q');
    q.focus();
    q.value = 'alpha';
    q.dispatchEvent(new a.win.Event('input'));
    await until(() => a.$$('#rows .row').length === 1, 'the filtered list');
    key(a, q, 'ArrowDown');
    await until(() => selectedIds(a)[0] === 'a1', 'the filtered row selected');
    assert.equal(selectedIds(a).length, 1);
  } finally { a.close(); }
});

test('app: editing the focused item brings the focus back to its row', async () => {
  const a = await openApp();
  try {
    await unlock(a);
    await focusAndSelect(a, 'b2');
    key(a, a.row('b2'), 'e');
    const f = await until(() => a.$('#editor'), 'the editor');
    f.elements.name.value = 'Bravo renamed';
    f.requestSubmit();
    await until(() => a.row('b2')?.querySelector('.row-title').textContent === 'Bravo renamed', 'the saved name in the list');
    await until(() => a.doc.activeElement === a.row('b2'), 'the focus back on the row');
    assert.deepEqual(selectedIds(a), ['b2']);

    // Edit from a row's menu opens that item in the editor.
    rightClick(a, a.row('a1'));
    await until(() => menu(a), 'the menu');
    pick(a, 'Edit');
    const g = await until(() => a.$('#editor'), 'the editor from the menu');
    assert.equal(g.elements.name.value, 'Alpha example');
    assert.deepEqual(selectedIds(a), ['a1']);
  } finally { a.close(); }
});

test('app: small screens: overflow buttons show, long press opens the same menu without opening the item', async () => {
  const a = await openApp({ width: 380, height: 700 });
  try {
    await unlock(a);
    a.$('#tiles [data-view="all"]').click();
    await until(() => a.doc.getElementById('app').dataset.screen === 'list', 'the list screen');
    const more = a.row('a1').querySelector('[data-row-more]');
    assert.equal(a.win.getComputedStyle(more).opacity, '1', 'the overflow button is always visible');

    const target = a.row('a1').querySelector('.row-text');
    const r = target.getBoundingClientRect();
    const at = { bubbles: true, cancelable: true, pointerType: 'touch', clientX: r.left + 10, clientY: r.top + 10 };
    target.dispatchEvent(new a.win.PointerEvent('pointerdown', at));
    await until(() => menu(a), 'the long-press menu', 2000);
    // Lifting the finger: the browser follows with a click, which must not open the item.
    target.dispatchEvent(new a.win.PointerEvent('pointerup', at));
    target.dispatchEvent(new a.win.MouseEvent('click', { bubbles: true, cancelable: true, clientX: at.clientX, clientY: at.clientY }));
    await sleep(50);
    assert.ok(menu(a), 'the menu stays open');
    assert.deepEqual(labels(a), LOGIN_TOTP);
    assert.equal(a.doc.getElementById('app').dataset.screen, 'list', 'the item did not open');
    assert.deepEqual(selectedIds(a), []);
    const m = menu(a).getBoundingClientRect();
    assert.ok(m.left >= 0 && m.right <= a.win.innerWidth && m.bottom <= a.win.innerHeight, 'the menu fits the screen');
    await closeMenu(a);

    more.click();
    await until(() => menu(a), 'the overflow menu');
    assert.deepEqual(labels(a), LOGIN_TOTP);
    await closeMenu(a);
  } finally { a.close(); }
});

test('app: editable and selectable text keeps the browser\'s own selection and menu', async () => {
  const a = await openApp();
  try {
    await unlock(a);
    const e = rightClick(a, a.$('#q'));
    assert.ok(!e.defaultPrevented && !menu(a), 'the search field keeps its native menu');
    await focusAndSelect(a, 'a1');
    const v = a.$('#detail .f-value');
    assert.equal(a.win.getComputedStyle(v).userSelect, 'text', 'field values stay selectable');
    const e2 = rightClick(a, v);
    assert.ok(!e2.defaultPrevented && !menu(a), 'the detail pane keeps the native menu');
    a.$('#detail [data-act="edit"]').click();
    const f = await until(() => a.$('#editor'), 'the editor');
    const name = f.elements.name;
    name.focus();
    key(a, name, 'ContextMenu');
    assert.ok(!menu(a), 'no item menu while typing');
  } finally { a.close(); }
});

test('settings: browser setup only downloads checked bytes and never registers a remote host', async () => {
  const a = await openApp();
  try {
    await unlock(a);
    a.$('[data-view="settings"]').click();
    const guide = await until(() => a.$('.browser-setup'), 'browser setup');
    guide.querySelector('summary').click();
    assert.ok(guide.querySelector('.manual-setup').open);
    assert.ok(a.$('[data-s=desktop]').disabled);
    assert.ok(guide.textContent.includes('Load unpacked'));
    assert.ok(guide.textContent.includes('No terminal or ZIP required'));
    assert.ok(guide.textContent.includes('Reload to activate'));
    assert.ok(!guide.querySelector('details details').open);
    assert.ok(a.$('#extension-options').hidden);
    assert.ok(!a.$('#desktop-auto').checked);
    assert.ok(a.$('#desktop-auto').disabled);
    assert.ok(!guide.textContent.includes('browser-setup '));
    assert.ok(guide.textContent.includes('~/.solcrypt-extension/current'));
    const select = a.$('#ext-browser');
    select.value = 'chromium';
    select.dispatchEvent(new a.win.Event('change', { bubbles: true }));
    assert.equal(a.$('#ext-page').textContent, 'chrome://extensions');
    const downloads = [];
    a.win.HTMLAnchorElement.prototype.click = function () { downloads.push(this.download); };
    const button = a.$('[data-s="extension"]');
    const start = a.fake.calls.length;
    button.click();
    await until(() => !button.disabled, 'checksum');
    assert.deepEqual(downloads, ['solcrypt-extension-1.2.3-chrome.zip']);
    const helper = a.$('[data-s="helper"]');
    helper.click();
    await until(() => !helper.disabled, 'helper source');
    assert.equal(downloads[1], 'solcrypt-native-1.2.3-source.zip');
    assert.ok(a.$('#helper-build').textContent.endsWith('register chromium'));
    a.fake.extension.data = 'YWJk';
    button.click();
    await until(() => !button.disabled, 'corrupt ZIP rejected');
    assert.equal(downloads.length, 2);
    assert.ok(a.$('#ext-status').textContent.includes('Verification failed'));
    assert.deepEqual(a.fake.calls.slice(start), ['browser_extension', 'browser_extension', 'browser_extension']);
  } finally { a.close(); }
});

test('app: a lock clears the sidebar, and drops a late generated password or export', async () => {
  const a = await openApp();
  try {
    a.fake.item('b2').folder = 'Synthetic folder';
    await unlock(a);
    await until(() => a.$('#folders').textContent.includes('Synthetic folder'), 'the folder');
    await lockFromApp(a);
    assert.equal(a.$('#folders').childElementCount + a.$('#tiles').childElementCount, 0, 'no folder name or count stays');

    await unlock(a);
    a.fake.hold('generate');
    a.$('[data-view="generator"]').click();
    await until(() => a.fake.pending('generate') === 1, 'the generator request');
    await lockFromApp(a);
    a.fake.release('generate');
    await sleep(100);
    assert.ok(!a.doc.body.textContent.includes('synthetic-generated'));

    // The generator stays the open view, so there is no list to wait for.
    a.$('#unlock').elements.pw.value = PASSWORD;
    a.$('#unlock').requestSubmit();
    (await until(() => a.mode() === 'vault' && a.$('[data-view="settings"]'), 'the vault')).click();
    let files = 0;
    a.win.URL.createObjectURL = () => { files++; return 'about:blank#file'; };
    a.fake.hold('export');
    (await until(() => a.$('[data-s="export"]'), 'the export button')).click();
    const pw = await until(() => a.$('sol-dialog [name="p1"]'), 'the password question');
    pw.value = pw.form.p2.value = 'synthetic export password';
    pw.form.requestSubmit();
    await until(() => a.fake.pending('export') === 1, 'the export request');
    await lockFromApp(a);
    a.fake.release('export');
    await sleep(100);
    assert.equal(files, 0, 'no file is written after a lock');
  } finally { a.close(); }
});

test('New Nostr identity uses secure creation and preserves the five ordinary types', async () => {
  const a = await openApp();
  try {
    await unlock(a);
    a.$('#new').click();
    await until(() => menu(a), 'New menu');
    assert.deepEqual(labels(a), ['Login', 'Secure note', 'Card', 'Identity', 'Crypto wallet', 'New Nostr identity']);
    const start = a.fake.calls.length;
    pick(a, 'New Nostr identity');
    const pw = await until(() => a.$('.dlg-form input[name=p1]'), 'reauthentication');
    pw.value = PASSWORD;
    pw.form.requestSubmit();
    await until(() => a.$('#nostr-review')?.textContent.includes('npub1fixture'), 'public identity');
    assert.ok(a.$('#nostr-review').textContent.includes('portable recovery'));
    assert.ok(!a.fake.calls.slice(start).includes('add'));
    a.$('[data-view="all"]').click();
    await until(() => a.$('[data-signer-key]'), 'new identity in All');
    await lockFromApp(a);
    assert.ok(!a.$('[data-signer-key]'));
    await unlock(a);
    a.$('[data-view="identity"]').click();
    const entry = await until(() => a.$('[data-signer-key]'), 'existing identity after unlock');
    assert.ok(entry.textContent.includes('npub1fixture'));
    assert.ok(!entry.hasAttribute('data-id'));
    key(a, entry, 'Delete');
    entry.click();
    const d = await until(() => a.$('sol-dialog[data-signer]'), 'read-only public detail');
    assert.ok(d.querySelector('[data-choice=backup]'));
    assert.ok(!d.querySelector('[data-act]'));
    d.querySelector('[data-public=Npub]').click();
    await until(() => a.fake.clip.includes('npub1fixture'), 'copy npub');
    d.querySelector('[data-public=Hex]').click();
    await until(() => a.fake.clip.includes('abcd'), 'copy hex');
    await lockFromApp(a);
    assert.ok(!a.$('sol-dialog[data-signer]'));
    assert.ok(!a.fake.calls.slice(start).some(x => ['get','update','trash','purge'].includes(x)));
  } finally { a.close(); }
});

test('settings: reentering directly shows the live item count without changing views', async () => {
  const a = await openApp();
  try {
    await unlock(a);
    a.$('[data-view="settings"]').click();
    const count = () => a.$('#tool .row-value')?.textContent;
    assert.equal(count(), '4');
    await lockFromApp(a);
    a.fake.hold('list');
    const form = a.$('#unlock');
    form.elements.pw.value = PASSWORD;
    form.requestSubmit();
    await until(() => a.fake.pending('list') === 2 && a.$('#settings-items'), 'Settings before rows');
    assert.equal(count(), '…');
    assert.equal(a.$('#settings-trash').textContent, '…');
    const browser = a.$('#ext-browser');
    a.fake.release('list');
    await until(() => a.$('#tiles [data-view="all"] .n')?.textContent === '4', 'sidebar showing four items');
    assert.equal(count(), '4');
    assert.equal(a.$('#settings-trash').textContent, '0');
    a.fake.item('b2').trashed = 1234;
    a.fake.removeRemote('c3');
    await until(() => count() === '2' && a.$('#settings-trash').textContent === '1', 'live counts');
    assert.ok(browser === a.$('#ext-browser'));
  } finally { a.close(); }
});
