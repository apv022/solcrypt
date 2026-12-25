// Freeman Market's real page in a real, installed Brave, signed in with SolCrypt's packaged extension, its Linux helper
// and a real Sol daemon. Made-up identities, a relay and a wallet server on this machine, money that isn't.
//   make package                        builds build/solcrypt-app
//   xvfb-run (with a window manager) node market.mjs <solcrypt app folder> <freeman checkout> <sol> <brave> [pictures]
// The checkout needs `npm ci && npm run build` in app/. The desktop helper refuses to run as root.
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import { Browser, Computer, PASSWORD, serve, sleep, steps, until } from './stage.mjs';

const [, , app, freeman, sol, brave, out = '/tmp/solcrypt-browser-pictures'] = process.argv;
const { chromium } = createRequire(process.env.PLAYWRIGHT || import.meta.url)('playwright-core');
const from = (p) => import(pathToFileURL(path.resolve(freeman, 'app', p)).href);
const [{ startRelay, serveSite }, { startFakeWallet }, { onlyThisMachine }] = await Promise.all([from('test/ln/stage.mjs'), from('test/harness/fake-wallet.mjs'), from('test/phones/fence.mjs')]);
const dist = path.resolve(freeman, 'app/dist');
fs.mkdirSync(out, { recursive: true });

const id = (x) => `[data-testid="${x}"]`;
const HOST = 'freeman.solarae.io';
const assert = (ok, why) => { if (!ok) throw new Error(why); };
const says = (q, ...words) => { for (const w of words) assert([q.title, q.words].join('\n').includes(w), `the question doesn't say "${w}": ${q.title} | ${q.words}`); return q; };

const computer = new Computer(sol);
const [relay, wallet, site, other] = await Promise.all([startRelay(), startFakeWallet(), serveSite(dist), chromium.launch({ executablePath: brave, args: ['--no-sandbox'] })]);
let step = { bad: 1 };
try {
  await computer.start(app);
  const me = computer.identity();
  computer.setup();
  const b = await Browser.open(computer, brave);
  await serve(b.context, { [HOST]: dist }, { 'relay.damus.io': relay.url }); // one of the page's own relays, played by ours
  const problems = [];
  const open = async (url) => { const p = await b.context.newPage(); p.on('pageerror', (e) => problems.push(e.message)); await p.goto(url); await p.bringToFront(); return p; };
  const base = `https://${HOST}/`;
  const seller = await open(`${base}#/sell`);
  // Reload rather than follow the link, so that every page starts the way it does for a person coming back.
  const go = async (hash) => { if (seller.url() === base + hash) await seller.reload(); else { await seller.goto(base + hash); await seller.reload(); } await seller.bringToFront(); };
  const shot = (p, name) => p.screenshot({ path: path.join(out, `${name}.png`), animations: 'disabled' }).catch(() => {});
  const toast = (text) => seller.locator('#toast', { hasText: text }).waitFor({ timeout: 6000 });
  const listing = (title) => seller.locator(id('my-listing'), { hasText: title });
  const phone = async (hash) => {
    const c = await other.newContext({ viewport: { width: 412, height: 785 }, isMobile: true, hasTouch: true });
    await onlyThisMachine(c);
    const p = await c.newPage();
    await p.goto(`${site.url}?relays=${encodeURIComponent(relay.url)}${hash}`);
    return p;
  };
  const asked = async (fn, n, ms = 1500) => { // exactly this many questions, and none after
    const before = b.questions.length;
    await fn();
    await sleep(ms);
    assert(b.questions.length - before === n, `${b.questions.length - before} questions, not ${n}: ${b.log(before)}`);
  };
  step = steps(b, async (n) => { await shot(seller, `fail-${n}`); console.log(`     the page: ${JSON.stringify(await seller.evaluate(() => document.body.innerText.replace(/\s+/g, ' ').slice(0, 500)))}`); });

  // ---- Freeman ----

  await step('sign in: one question, and the key it shares', async () => {
    await asked(async () => {
      await seller.click(id('acct-have'));
      const q = await b.question('Share your public key?');
      assert(q.origin === `https://${HOST}` && !q.password, 'the window names the site and needs no password');
      await shot(q.page, 'sign-in');
      await b.answer(q);
      await seller.waitForSelector(id('sell-title'));
    }, 1);
    assert(computer.review().Rules.some((r) => r.Scope === 'share public key' && r.Client === `https://${HOST}` && r.Preferred === me), 'the permission is not in Settings');
  });

  const publish = async (title, stock = '3') => {
    await go('#/sell');
    await seller.fill(id('sell-title'), title);
    await seller.fill(id('sell-price'), '500');
    await seller.click('details.disclosure > summary');
    await seller.fill(id('sell-qty'), stock);
    await seller.click(id('publish-listing-btn'));
    says(await b.question('List for sale'), title, '500 sats');
    await b.yes('List for sale');
    await seller.waitForSelector(id('listing-live-panel'));
  };
  await step('list a pen: one question, though the page asks who you are again first', async () => {
    await asked(() => publish('Test pen'), 1);
  });

  await step('a practice sale at the counter, start to finish', async () => {
    await go('#/inperson');
    await asked(async () => {
      await seller.click(id('setup-practice'));
      says(await b.question('Make a practice code'), 'Test pen', 'No money moves');
      await b.yes('Make a practice code');
      await seller.locator('.code.practice').waitFor();
      const buyer = await phone(`#p/${await seller.locator(id('inperson-qr-stage')).getAttribute('data-link')}`);
      await sleep(1000); // the page makes its note to the seller after it's on the screen
      await buyer.click(id('pay-btn'));
      const q = says(await b.question('Let it read an order message'), 'Practice sale finished');
      await shot(q.page, 'read');
      await b.answer(q);
      await seller.locator(`#paid-overlay.practice:not(.hidden) ${id('paid-title')}`).waitFor();
      says(await b.question('Confirm the payment came'));
      await b.yes('Confirm the payment came');
      await buyer.locator(`#paid-overlay.practice:not(.hidden) ${id('paid-title')}`).waitFor();
      await buyer.context().close();
      await b.yes('Make a practice code'); // for the next customer
    }, 4);
    await seller.click(id('paid-next'));
    await seller.locator('.code.practice').waitFor();
  });

  await step('a counter sale with pretend money: the code, one less in stock, the receipt', async () => {
    await go('#/inperson');
    await seller.fill(id('lud16-input'), wallet.address('test'));
    await seller.click(id('save-lud16-btn'));
    await b.yes('Make a code to get paid');
    await seller.locator('.code:not(.practice)').waitFor();
    const buyer = await phone(`#p/${await seller.locator(id('inperson-qr-stage')).getAttribute('data-link')}`);
    await buyer.locator(id('pay-btn')).waitFor();
    wallet.pay([...wallet.made.values()].at(-1).pr);
    await seller.locator(`#paid-overlay:not(.hidden) ${id('paid-title')}`).waitFor({ timeout: 20000 });
    const rest = [];
    for (let i = 0; i < 3; i++) { rest.push(await b.question()); await b.answer(rest[i]); } // in the order the page asks
    says({ title: rest.map((q) => q.title).sort().join(), words: rest.map((q) => q.words).join('\n') }, 'Confirm the payment came', 'List for sale: Test pen', 'In stock: 2', 'Make a code to get paid');
    await seller.click(id('paid-next'));
    await buyer.context().close();
  });

  await step('no to Mark sold means no, in words, and the listing stays', async () => {
    await go('#/listings');
    await listing('Test pen').locator(id('mark-sold')).click();
    await b.no('Mark as sold: Test pen');
    await toast('You denied this in SolCrypt');
    await shot(seller, 'said-no');
    await listing('Test pen').locator(id('mark-sold')).waitFor();
  });

  await step('Mark sold: one question', async () => {
    await asked(async () => {
      await listing('Test pen').locator(id('mark-sold')).click();
      await shot((await b.question('Mark as sold: Test pen')).page, 'mark-sold');
      await b.yes('Mark as sold: Test pen');
      await listing('Test pen').locator(id('mark-sold'), { hasText: 'Put back up' }).waitFor();
    }, 1);
  });

  await step('Take down something already sold: one question', async () => {
    await asked(async () => {
      await listing('Test pen').locator(id('take-down')).click();
      await seller.click(id('take-down-yes'));
      await b.yes('Delete a listing');
      await listing('Test pen').waitFor({ state: 'detached' });
    }, 1);
  });

  await step('Take down: sold, then deleted, two questions in the same window', async () => {
    await publish('Test notebook', '1');
    await go('#/listings');
    await asked(async () => {
      await listing('Test notebook').locator(id('take-down')).click();
      await seller.click(id('take-down-yes'));
      const first = await b.yes('Mark as sold: Test notebook');
      const second = says(await b.question('Delete a listing'), 'Test notebook');
      assert(first.page === second.page, 'a second window');
      assert(second.at - first.at < 4000, `the second question took ${second.at - first.at} ms`);
      await shot(second.page, 'delete');
      await b.answer(second);
      await listing('Test notebook').waitFor({ state: 'detached' });
    }, 2);
    await sleep(1000);
    await seller.reload();
    await seller.locator(id('no-listings')).waitFor();
    assert(!await listing('Test notebook').count(), 'it came back');
  });

  await step('locked: nothing is signed, the page isn’t told why, and an unlock starts over', async () => {
    await publish('Test mug', '1');
    await go('#/listings');
    await listing('Test mug').locator(id('mark-sold')).click();
    const q = await b.question('Mark as sold');
    computer.lock();
    await b.answer(q);
    await toast('SolCrypt couldn’t answer');
    await listing('Test mug').locator(id('mark-sold')).click();
    await until(async () => await b.why() === 'locked', 'the toolbar to say it is locked');
    assert(!/locked/i.test(await seller.locator('#toast').innerText()), 'the page was told the vault is locked');
    computer.unlock();
    await seller.bringToFront();
    await sleep(1600);
    await listing('Test mug').locator(id('mark-sold')).click();
    await b.yes('Share your public key?'); // a lock ends the permission
    await b.yes('Mark as sold: Test mug');
    await listing('Test mug').locator(id('mark-sold'), { hasText: 'Put back up' }).waitFor();
  });

  await step('taking the permission back, and blocking the site', async () => {
    computer.do('nostr', { op: 'forget', client: `https://${HOST}`, key: 'share public key', password: PASSWORD });
    await publishAfterForget();
    computer.do('nostr', { op: 'revoke', client: `https://${HOST}`, password: PASSWORD });
    await go('#/sell');
    await asked(async () => {
      await seller.fill(id('sell-title'), 'Blocked');
      await seller.fill(id('sell-price'), '1');
      await seller.click(id('publish-listing-btn'));
      await toast('SolCrypt couldn’t answer');
      assert(await b.why() === 'blocked', await b.why());
    }, 0, 300);
  });
  async function publishAfterForget() {
    await go('#/sell');
    await seller.fill(id('sell-title'), 'Test cup');
    await seller.fill(id('sell-price'), '500');
    await seller.click(id('publish-listing-btn'));
    await b.yes('Share your public key?');
    await b.yes('List for sale: Test cup');
    await seller.waitForSelector(id('listing-live-panel'));
  }

  if (problems.length) { step.bad += 1; console.log(`FAIL page errors: ${[...new Set(problems)].join(' / ')}`); }
  console.log(`${b.questions.length} questions in all, ${step.bad} failed`);
} catch (err) {
  step.bad = 1;
  console.log(`FAIL ${err.stack}`);
} finally {
  await computer.stop();
  await Promise.all([other.close(), relay.kill(), wallet.stop(), site.stop()]);
}
process.exit(step.bad ? 1 : 0);
