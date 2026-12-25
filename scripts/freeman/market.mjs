// Freeman Market's real page, signed in with SolCrypt's real pairing and signing code. One machine, throwaway keys,
// a relay and a wallet server that hold nothing. The phone's screens are not in this: see scripts/nip46 for those.
//   android/test.sh                            builds the Java classes this runs
//   node market.mjs <freemanmarket checkout> <chromium> [folder for pictures]
// The checkout needs `npm ci && npm run build` in app/. playwright-core is looked up from PLAYWRIGHT or here.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import { SolCrypt } from './solcrypt.mjs';

const [, , freeman, executablePath, out = '/tmp/solcrypt-freeman'] = process.argv;
const { chromium } = createRequire(process.env.PLAYWRIGHT || import.meta.url)('playwright-core');
const from = (p) => import(pathToFileURL(path.resolve(freeman, 'app', p)).href);
const [{ startRelay, serveSite }, { startFakeWallet }, { onlyThisMachine }] = await Promise.all([from('test/ln/stage.mjs'), from('test/harness/fake-wallet.mjs'), from('test/phones/fence.mjs')]);
fs.mkdirSync(out, { recursive: true });

const [relay, wallet, site, chrome] = await Promise.all([startRelay(), startFakeWallet(), serveSite(path.resolve(freeman, 'app/dist')), chromium.launch({ executablePath, args: ['--no-sandbox', '--headless=new', '--use-gl=angle', '--use-angle=swiftshader'] })]);
const base = `${site.url}?relays=${encodeURIComponent(relay.url)}`;
const id = (x) => `[data-testid="${x}"]`;
const PIXEL = { viewport: { width: 412, height: 785 }, isMobile: true, hasTouch: true, userAgent: 'Mozilla/5.0 (Linux; Android 16; Pixel 9a) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36' };
const assert = (ok, why) => { if (!ok) throw new Error(why); };
const problems = [];
let bad = 0;
async function phone(name) {
  const ctx = await chrome.newContext(PIXEL);
  ctx.setDefaultTimeout(12000);
  await onlyThisMachine(ctx);
  const p = await ctx.newPage();
  p.label = name;
  p.on('pageerror', (e) => problems.push(`${name}: ${e.message}`));
  return p;
}
const go = (p, hash) => (p.url() === `${base}${hash}` ? p.reload() : p.goto(`${base}${hash}`));
const shot = (p, name) => p.waitForTimeout(250).then(() => p.screenshot({ path: path.join(out, `${name}.png`), animations: 'disabled' }));
async function step(name, fn) {
  if (bad) return; // each builds on the last
  const before = sc.shown.length;
  try {
    await fn();
    console.log(`ok   ${name}`);
  } catch (err) {
    bad += 1;
    console.log(`FAIL ${name}: ${err.message.split('\n').slice(0, 4).join(' ')}`);
    for (const p of [seller, buyer]) console.log(`     ${p.label} at ${new URL(p.url()).hash.slice(0, 20)}: ${JSON.stringify(await p.evaluate(() => document.body.innerText.replace(/\s+/g, ' ').slice(0, 700)).catch(() => '?'))}`);
    for (const p of [seller, buyer]) await p.screenshot({ path: path.join(out, `fail-${bad}-${p.label}.png`) }).catch(() => {});
  }
  for (const q of sc.shown.slice(before)) console.log(`       ${q.said || 'waiting'}: ${q.title} | ${q.lines.join(' | ').slice(0, 200)}`);
}
const says = (q, ...words) => { for (const w of words) assert([q.title, ...q.lines].join('\n').includes(w), `the question doesn't say "${w}": ${JSON.stringify(q)}`); return q; };
const state = (p, s) => p.locator(`${id('order-state-pill')}[data-state=${s}]`).waitFor();

const sc = new SolCrypt(crypto.randomBytes(32).toString('hex'));
const [seller, buyer] = await Promise.all([phone('seller'), phone('buyer')]);
const bar = seller.locator(`${id('signer-bar')}:not(.hidden)`);
try {
  await step('sign in from the link', async () => {
    await go(seller, '#/sell');
    await seller.click(id('acct-have'));
    await seller.waitForSelector(id('nostrconnect-btn'));
    const uri = await seller.evaluate((s) => { const a = document.querySelector(s); a.addEventListener('click', (e) => e.preventDefault()); return a.href; }, id('nostrconnect-btn'));
    await seller.click(id('nostrconnect-btn'));
    await sc.open(uri);
    await seller.waitForSelector(id('sell-title'), { timeout: 20000 });
    assert(await seller.evaluate(() => window.__FREEMAN_APP__.activeKey) === sc.pubkey, 'not this account');
    assert(!sc.shown.length, 'signing in asked for more than the pairing');
    await seller.evaluate((a) => { const app = window.__FREEMAN_APP__; app.wallets.lud16 = a; return app.persistWallets(); }, wallet.address('apv'));
  });

  await step('list something: one question, after more than 20 seconds of reading', async () => {
    await go(seller, '#/sell');
    await seller.fill(id('sell-title'), 'Leather notebook');
    await seller.fill(id('sell-price'), '12000');
    await seller.click(id('sell-delivery'));
    await seller.click('[role=option][data-value=shipping]');
    await seller.fill(id('sell-ship-cost'), '3000');
    await seller.fill(id('sell-area'), 'Surrey, BC');
    await seller.fill(id('sell-terms'), 'Ships in 2 days, anywhere in Canada.');
    await seller.click('details.disclosure > summary');
    await seller.fill(id('sell-qty'), '3');
    await seller.click(id('publish-listing-btn'));
    const q = says(await sc.question('sale'), 'Leather notebook', '12,000', '3,000', 'Surrey, BC');
    await bar.waitFor();
    await shot(seller, 'waiting');
    await seller.waitForTimeout(23000);
    sc.yes(q);
    await seller.waitForSelector(id('listing-live-panel'));
    await bar.waitFor({ state: 'detached', timeout: 2000 }).catch(() => seller.locator(id('signer-bar')).waitFor({ state: 'hidden' }));
  });

  await step('no means no, in words', async () => {
    await go(seller, '#/listings');
    await seller.locator(id('my-listing')).locator(id('mark-sold')).click();
    sc.no(await sc.question('Mark as sold'));
    await seller.locator('#toast', { hasText: 'You said no in your signer app' }).waitFor();
    await shot(seller, 'said-no');
  });

  await step('a locked SolCrypt waits for the unlock, and stop waiting works', async () => {
    sc.tell('lock');
    await seller.locator(id('my-listing')).locator(id('mark-sold')).click();
    await bar.waitFor();
    assert(!sc.waits.length, 'it read the request while locked');
    sc.tell('unlock');
    const q = says(await sc.question('Mark as sold'));
    await seller.click(id('signer-stop'));
    await seller.locator('#toast', { hasText: 'No answer from your signer app' }).waitFor();
    sc.no(q);
  });

  await step('sell it on the counter for real (test) money', async () => {
    await go(seller, '#/inperson');
    sc.auto = true;
    await seller.waitForSelector(id('inperson-qr-stage'));
    says(sc.shown.at(-1), 'Leather notebook');
    const link = await seller.locator(id('inperson-qr-stage')).getAttribute('data-link');
    await go(buyer, `#p/${link}`);
    await buyer.click(id('pay-btn'));
    const pr = await buyer.evaluate(() => (document.querySelector('a[href^="lightning:"]')?.href || '').replace('lightning:', ''));
    wallet.pay(pr || [...wallet.made.values()].at(-1).pr);
    await Promise.all([seller, buyer].map((p) => p.locator(`#paid-overlay:not(.hidden) ${id('paid-title')}`).waitFor({ timeout: 15000 })));
    await seller.click(id('paid-next'));
    await seller.waitForTimeout(2500); // stock, the buyer's receipt, a code for the next customer
    sc.auto = false;
  });

  await step('a stranger orders online: SolCrypt shows the order before Freeman gets it', async () => {
    await go(seller, '#/orders');
    await go(buyer, '#/');
    const ask = buyer.locator(id('ask-seller-btn'));
    buyer.on('framenavigated', (x) => console.log(`     buyer went to ${new URL(x.url()).hash.slice(0, 12)}`));
    console.log(`     ${await chrome.version()} ${JSON.stringify(await buyer.evaluate(() => { const c = document.querySelector('[data-testid=listing-card]'); if (!c) return 'no card'; const r = c.getBoundingClientRect(); const e = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2); return [r.x, r.y, r.width, r.height, innerHeight, e?.outerHTML.slice(0, 200), c.getAttribute('href').slice(0, 30)]; }))}`);
    await buyer.evaluate(() => { window.__ev = []; for (const t of ['pointerdown', 'pointerup', 'pointercancel', 'touchstart', 'touchend', 'click']) document.addEventListener(t, (e) => { window.__ev.push([t, Math.round(e.clientX ?? -1), Math.round(e.clientY ?? -1), e.target.className || e.target.tagName, scrollY, e.defaultPrevented]); setTimeout(() => window.__ev.push([t, 'after', e.defaultPrevented, location.hash.slice(0, 6)]), 0); }, true); });
    for (let i = 0; i < 6 && !await ask.isVisible(); i++) { // the feed may redraw under the first tap
      await buyer.locator(id('listing-card'), { hasText: 'Leather notebook' }).click({ timeout: 4000 }).catch((e) => console.log(`     card: ${e.message.replace(/\s+/g, ' ').slice(0, 900)}`));
      console.log(`     then at ${new URL(buyer.url()).hash.slice(0, 12)}`);
      await ask.waitFor({ timeout: 3000 }).catch(() => {});
      if (i === 0) console.log(`     events ${JSON.stringify(await buyer.evaluate(() => window.__ev))}`);
      if (i === 2) await buyer.evaluate(() => document.querySelector('[data-testid=listing-card]').click());
    }
    await ask.click();
    await buyer.fill(id('ask-text'), 'Hi, is it still available?');
    await buyer.click(id('ask-send'));
    await state(buyer, 'requested');
    const q = says(await sc.question('read'), 'Leather notebook');
    assert(!await seller.locator('#news-bar', { hasText: 'Leather notebook' }).isVisible(), 'the page had it already');
    for (const w of [...sc.waits]) sc.yes(w); // the order and the note that came with it, on one screen
    sc.auto = true;
    await seller.locator('#news-bar', { hasText: 'Leather notebook' }).waitFor();
    await seller.waitForTimeout(800);
  });
  await step('accept', async () => {
    await seller.click('#news-bar a');
    await seller.click(id('accept-order-btn'));
    await state(buyer, 'payment_requested');
    await seller.waitForTimeout(800);
  });
  await step('address, payment', async () => {
    await buyer.fill(id('shipping-address-input'), 'Sam Example\n12 Test Street\nBurnaby BC');
    await buyer.click(id('send-address-btn'));
    const pay = buyer.locator(id('order-pay'));
    await pay.waitFor();
    wallet.pay((await pay.getAttribute('href')).replace('lightning:', ''));
    await Promise.all([seller, buyer].map((p) => p.locator(`#paid-overlay:not(.hidden) ${id('paid-title')}`).waitFor({ timeout: 20000 })));
    await buyer.click(id('paid-done'));
    await seller.click(id('paid-next'));
    await seller.waitForTimeout(1500);
  });
  await step('sent, arrived', async () => {
    await go(seller, '#/orders');
    await seller.locator(id('order-row'), { hasText: 'Leather notebook' }).click();
    await seller.locator(id('shipping-address-box'), { hasText: '12 Test Street' }).waitFor();
    await seller.fill(id('tracking-input'), 'CP 123 456');
    await seller.click(id('handoff-btn'));
    await buyer.locator(id('tracking'), { hasText: 'CP 123 456' }).waitFor();
    await buyer.click(id('confirm-received-btn'));
    await Promise.all([state(buyer, 'completed'), state(seller, 'completed')]);
    await seller.waitForTimeout(1000);
  });
  await step('a reload asks about nothing again', async () => {
    await seller.reload();
    await state(seller, 'completed');
    await seller.waitForTimeout(3500);
  });
  await step('take the listing down', async () => {
    await go(seller, '#/listings');
    await seller.locator(id('my-listing')).first().locator(id('take-down')).click();
    await seller.click(id('take-down-yes'));
    await seller.locator(id('no-listings')).waitFor();
  });
} finally {
  if (problems.length) { bad += 1; console.log(`FAIL page errors: ${[...new Set(problems)].join(' / ')}`); }
  console.log(`${sc.shown.length} questions in all, ${bad} failed`);
  sc.close();
  await chrome.close();
  await Promise.all([relay.kill(), wallet.stop(), site.stop()]);
}
process.exit(bad ? 1 : 0);
