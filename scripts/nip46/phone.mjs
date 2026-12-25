// See run.sh. Chrome on the emulator is driven like a person's (Playwright), SolCrypt's screens by what they say
// (uiautomator). Keys, vault and money are all made up. Prints labels only, never a link, key or message.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';

const freeman = path.resolve(process.argv[2]);
const { _android, chromium } = createRequire(process.env.PLAYWRIGHT)('playwright-core');
const from = (p) => import(pathToFileURL(path.join(freeman, 'app', p)).href);
const [{ startRelay, serveSite }, { startFakeWallet }] = await Promise.all([from('test/ln/stage.mjs'), from('test/harness/fake-wallet.mjs')]);
const id = (x) => `[data-testid="${x}"]`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const PASSWORD = 'DisposableOnly56';

const adb = (...a) => execFileSync('adb', a, { timeout: 30000, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
const shell = (...a) => adb('shell', ...a);
function ui() {
  try { if (!shell('uiautomator', 'dump', '/sdcard/ui.xml').includes('dumped')) return []; } catch { return []; }
  const un = (s) => s.replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(n)).replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
  return [...shell('cat', '/sdcard/ui.xml').matchAll(/<node ([^>]*?)\/?>/g)].map((m) => {
    const n = Object.fromEntries([...m[1].matchAll(/([\w-]+)="([^"]*)"/g)].map((x) => [x[1], un(x[2])]));
    const [x, y, a, b] = n.bounds.match(/\d+/g).map(Number);
    return { ...n, label: n.text || n['content-desc'], x: (x + a) / 2, y: (y + b) / 2, h: b - y };
  });
}
const labels = () => ui().filter((n) => n.label && n.password !== 'true').map((n) => n.label.replace(/npub1\w+|nostrconnect\S+|[0-9a-f]{16,}/g, '…').slice(0, 90));
/** What the screen says, scrolling down for it if needed. */
async function find(re, { tries = 12, scroll = false, or = null } = {}) {
  for (let i = 0; i < tries; i++) {
    const nodes = ui();
    const wait = nodes.find((n) => /isn't responding/.test(n.label));
    if (wait) { const w = nodes.find((n) => n.label === 'Wait'); if (w) tap(w); continue; }
    const hit = nodes.find((n) => re.test(n.label) && n.h > 8);
    if (hit) return hit;
    if (or) await or(nodes);
    if (scroll && i > 0) shell('input', 'swipe', 360, 1050, 360, 450, 300);
    await sleep(400);
  }
  throw new Error(`the phone doesn't say ${re}. It says: ${JSON.stringify(labels().slice(0, 30))}`);
}
const tap = (n) => shell('input', 'tap', Math.round(n.x), Math.round(n.y));
/** The screens ignore a tap in their first moment, so look, wait, and look again. */
async function press(re, opts = {}) { await find(re, { scroll: true, ...opts }); await sleep(900); tap(await find(re, opts)); }
async function unlock() {
  await find(/^Unlock$/);
  tap(ui().find((n) => n.class === 'android.widget.EditText'));
  shell('input', 'text', PASSWORD);
  shell('input', 'keyevent', 111);
  tap(await find(/^Unlock$/));
}
async function openNotification(re) {
  shell('cmd', 'statusbar', 'expand-notifications');
  await sleep(700);
  try { tap(await find(re, { tries: 25 })); } catch (e) { shell('cmd', 'statusbar', 'collapse'); throw e; }
  await sleep(800);
}
const inFront = () => /mCurrentFocus=.*?\{.*? ([\w.]+)\//.exec(shell('dumpsys', 'window'))?.[1];
async function until(fn, why, ms = 15000) { const end = Date.now() + ms; for (;;) { const v = await fn(); if (v) return v; if (Date.now() > end) throw new Error(why); await sleep(250); } }

// ---- the stage: a relay behind a real certificate, the built site, a wallet server without money ----
const [relay, site, wallet] = await Promise.all([startRelay(), serveSite(path.join(freeman, 'app/dist')), startFakeWallet()]);
const relayPort = Number(new URL(relay.url).port);
let calls = 0;
let knocks = 0;
const refused = new Set();
const front = tls.createServer({ key: fs.readFileSync(process.env.RELAY_KEY), cert: fs.readFileSync(process.env.RELAY_CERT) }, (c) => {
  calls += 1;
  const up = net.connect(relayPort, '127.0.0.1');
  c.pipe(up).pipe(c);
  for (const s of [c, up]) s.on('error', () => { c.destroy(); up.destroy(); });
});
front.on('connection', () => { knocks += 1; });
front.on('tlsClientError', (e) => refused.add(e.message.slice(0, 160)));
await new Promise((r) => front.listen(0, '127.0.0.1', r));
adb('reverse', 'tcp:443', `tcp:${front.address().port}`);
for (const port of [new URL(site.url).port, wallet.address('x').split(':')[1]]) adb('reverse', `tcp:${port}`, `tcp:${port}`);
const at = (r) => `${site.url}?relays=${encodeURIComponent(r)}`;

const [device] = await _android.devices();
const chrome = await device.launchBrowser({ args: ['--ignore-certificate-errors', '--disable-fre', '--no-first-run'] });
const page = chrome.pages()[0] || await chrome.newPage();
page.setDefaultTimeout(20000);
const desk = await chromium.launch({ executablePath: '/usr/bin/google-chrome', args: ['--no-sandbox'] });
const buyer = await desk.newPage();
buyer.setDefaultTimeout(20000);

// After an app switch Playwright's own waiting, which counts drawn frames, can hang. So ask the page itself.
const on = {
  see: (sel, text = '', ms = 20000) => until(() => page.evaluate(([q, x]) => [...document.querySelectorAll(q)].some((n) => n.getClientRects().length && n.textContent.includes(x)), [sel, text]), `the page doesn't show ${sel} ${text}`, ms),
  click: async (sel) => { await on.see(sel); await page.evaluate((q) => [...document.querySelectorAll(q)].find((n) => n.getClientRects().length).click(), sel); },
  fill: async (sel, value) => { await on.see(sel); await page.evaluate(([q, v]) => { const n = document.querySelector(q); n.value = v; n.dispatchEvent(new Event('input', { bubbles: true })); }, [sel, value]); },
};

let failed = 0;
async function step(name, fn) {
  if (failed) return;
  const t = Date.now();
  try { await fn(); console.log(`PASS ${name} (${Math.round((Date.now() - t) / 1000)} s)`); } catch (e) {
    failed += 1;
    console.log(`FAIL ${name}: ${e.message.split('\n').slice(0, 3).join(' ')}`);
    console.log(`     in front: ${inFront()}; the phone says ${JSON.stringify(labels().slice(0, 30))}`);
    console.log(`     the page says ${JSON.stringify((await page.evaluate(() => document.body.innerText.slice(0, 500)).catch(() => '?')))}`);
    console.log(`     relay: ${knocks} knocks, ${calls} let in, refused: ${[...refused].join(' / ')}`);
    console.log(`     page: ${await page.evaluate(() => Promise.race([new Promise((r) => requestAnimationFrame(() => r('drawing'))), new Promise((r) => setTimeout(() => r('not drawing'), 1500))]).then((x) => `${x}, ${document.visibilityState}`)).catch(() => '?')}`);
    try { console.log(`     lookup: ${shell('ping', '-c', '1', '-W', '2', process.env.RELAY_HOST).split('\n')[0]}`); } catch (x) { console.log(`     lookup: ${String(x.stderr || x.stdout || x.message).slice(0, 200)}`); }
    console.log(shell('logcat', '-d', '-t', '400', 'AndroidRuntime:E', 'ActivityTaskManager:I', '*:S').split('\n').filter((l) => /solcrypt|FATAL|at app\.|Exception/.test(l)).map((l) => l.replace(/dat=\S+/g, 'dat=…')).slice(-25).join('\n'));
  }
}
async function backInChrome() {
  await until(() => inFront() === 'com.android.chrome', 'the browser is not in front again');
  await sleep(1200);
  const promo = ui().find((n) => n.label === 'No thanks'); // Chrome's own offers, which hide the page
  if (promo) { tap(promo); await sleep(1000); }
}

await step('tapping "Open my signer app" in the browser opens SolCrypt', async () => {
  await page.goto(`${at(`wss://${process.env.RELAY_HOST}`)}#/sell`);
  await page.click(id('acct-have'));
  page.click(id('nostrconnect-btn')).catch(() => {}); // Playwright never hears the end of it: the browser is no longer in front
  await until(() => inFront() === 'app.solcrypt', 'SolCrypt did not open');
});
await step('unlock, read who asks, sign in, and the browser comes back signed in', async () => {
  await unlock();
  await find(/^Sign in to a website\?$/);
  await find(/says it's from Freeman Market at 127\.0\.0\.1|says it's from Freeman Market/);
  assert(!await page.evaluate(() => window.__FREEMAN_APP__.activeKey), 'signed in before a yes');
  await press(/^Sign in$/);
  await press(/^Allow$/);
  await press(/^Go back$/).catch(() => {}); // it also goes back by itself
  await backInChrome();
  await on.see(id('sell-title'));
});
await step('a listing waits for a notification, its approval shows title and price, and it goes out', async () => {
  await on.fill(id('sell-title'), 'Leather notebook');
  await on.fill(id('sell-price'), '12000');
  await on.click('details.disclosure > summary');
  await on.fill(id('sell-qty'), '3');
  await on.click(id('publish-listing-btn'));
  await openNotification(/^Freeman Market needs your approval$/);
  await find(/^List for sale: Leather notebook$/);
  await find(/^Price: 12,000 sats$/);
  assert(!await page.locator(id('listing-live-panel')).count(), 'listed without a yes');
  await sleep(6000); // reading, while the browser is behind
  await press(/^Approve$/);
  await backInChrome();
  await on.see(id('listing-live-panel'));
});
await step('locked: the request waits, shows nothing, and unlocking shows it. No means no', async () => {
  shell('am', 'start', '-W', '-n', 'app.solcrypt/.MainActivity');
  await press(/^Lock$/i, { scroll: false });
  await find(/^Unlock$/);
  shell('am', 'start', '-W', '-n', 'com.android.chrome/com.google.android.apps.chrome.Main');
  await page.evaluate(() => { location.hash = '#/listings'; });
  await on.click(`${id('my-listing')} ${id('mark-sold')}`);
  await openNotification(/^Freeman Market needs your approval$/);
  assert(!labels().some((l) => /notebook/i.test(l)), 'a locked SolCrypt showed the request');
  await unlock();
  await find(/^Mark as sold: Leather notebook$/);
  await press(/^No$/i);
  await backInChrome();
  await on.see('#toast', 'You said no in your signer app');
});
await step('an order from a stranger is shown before the website gets it', async () => {
  await buyer.goto(`${at(relay.url)}#/`);
  const ask = buyer.locator(id('ask-seller-btn'));
  for (let i = 0; i < 6 && !await ask.isVisible(); i++) { // the feed may redraw under the first tap
    await buyer.locator(id('listing-card'), { hasText: 'Leather notebook' }).click().catch(() => {});
    await ask.waitFor({ timeout: 3000 }).catch(() => {});
  }
  await ask.click();
  await buyer.fill(id('ask-text'), 'Is it still available?');
  await buyer.click(id('ask-send'));
  await openNotification(/^Freeman Market needs your approval$/);
  await find(/^Let it read/);
  await find(/^Item: Leather notebook$/, { scroll: true });
  await press(/^Let it read (this|these 2)$/i);
  if (await find(/^Let it read this$/, { tries: 5 }).catch(() => null)) await press(/^Let it read this$/);
  await backInChrome();
  await on.see('#news-bar', 'Leather notebook');
});
await step('the app-to-app signer still refuses a browser', async () => {
  shell('am', 'start', '-W', '-a', 'android.intent.action.VIEW', '-c', 'android.intent.category.BROWSABLE', '-d', "'nostrsigner:?type=get_public_key'", '-p', 'app.solcrypt');
  await sleep(1500);
  assert(!labels().some((l) => /Share a public key|Approve/.test(l)), 'it asked');
});
await step('disconnect ends it', async () => {
  shell('am', 'start', '-W', '-n', 'app.solcrypt/.RemoteActivity');
  await find(/^Connected websites$/);
  await press(/^Disconnect$/i);
  await sleep(1500);
  assert(!/RemoteService/.test(shell('dumpsys', 'activity', 'services', 'app.solcrypt')), 'still listening');
});
await step('the trial copy installs beside it, starts, and both are offered for a link', async () => {
  adb('install', '--no-incremental', process.env.TRIAL_APK);
  shell('monkey', '-p', 'app.solcrypt.trial', '1');
  await find(/^SolCrypt Trial$/);
  await find(/The password is: freeman/);
  shell('am', 'start', '-n', 'app.solcrypt.trial/app.solcrypt.RemoteActivity');
  await find(/^Unlock$/);
  const offered = shell('cmd', 'package', 'query-activities', '--brief', '-a', 'android.intent.action.VIEW', '-c', 'android.intent.category.BROWSABLE', '-d', 'nostrconnect://x');
  assert(/app\.solcrypt\//.test(offered) && /app\.solcrypt\.trial\//.test(offered), 'not both');
});
console.log(`${failed ? 'FAILED' : 'All passed'}. Relay connections through the certificate: ${calls}`);
process.exit(failed ? 1 : 0);

function assert(ok, why) { if (!ok) throw new Error(why); }
