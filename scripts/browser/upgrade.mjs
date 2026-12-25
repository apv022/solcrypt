// The way SolCrypt gets onto a laptop that already has it: the signed 0.3.16 app with its extension in an installed Brave,
// then this build of the app, then its extension. Also the two halves the other way round. Throwaway home and identity.
//   node upgrade.mjs <signed 0.3.16 app folder> <new app folder, built as a later version> <sol> <brave>
import fs from 'node:fs';
import path from 'node:path';
import { Browser, Computer, serve, sleep, steps, until } from './stage.mjs';

const [, , old, next, sol, brave] = process.argv;
const versionOf = (dir) => JSON.parse(fs.readFileSync(path.join(dir, 'app.json'))).version;
const assert = (ok, why) => { if (!ok) throw new Error(why); };
const SITE = 'https://shop.example';
const now = () => Math.floor(Date.now() / 1000);
const computer = new Computer(sol);
let step = { bad: 1 };
try {
  await computer.start(old);
  const me = computer.identity();
  let b = await Browser.open(computer, brave, null);
  assert(/./.test(await computer.fromSettings(b)), 'Settings said nothing');
  await b.context.close();
  b = await Browser.open(computer, brave);
  const sold = () => ({ kind: 30402, created_at: now(), tags: [['d', 'fm-1'], ['title', 'Test pen'], ['price', '500', 'SATS'], ['stock', '0'], ['status', 'sold']], content: 'A pen' });
  let page;
  const fresh = async () => {
    await page?.close();
    page = await b.context.newPage();
    await page.goto(`${SITE}/`);
    await page.bringToFront();
    await page.waitForFunction('!!window.nostr');
  };
  // Freeman's order of things: who are you, then the signature.
  const sell = () => page.evaluate(async (e) => { try { await nostr.getPublicKey(); return (await nostr.signEvent(e)).kind; } catch (err) { return err.message; } }, sold());
  const helper = () => b.inside("chrome.runtime.sendMessage({type:'ext.ping'}).then((r) => r.host.version)");
  await serve(b.context, { 'shop.example': '' });
  step = steps({ get questions() { return b.questions; }, log: (n) => b.log(n), why: () => b.why() });
  b.auto = () => 'yes';
  const slowly = b.answer.bind(b);

  await step(`signed ${versionOf(old)} signs in, and refuses the sale the way it was reported`, async () => {
    assert(b.version === versionOf(old), b.version);
    await fresh();
    assert(await page.evaluate('nostr.getPublicKey()') === me, 'key');
    assert(await sell() === 'SolCrypt denied the request' && await b.why() === 'cooldown', `quick: ${await b.why()}`);
    b.answer = async (...a) => { await sleep(2700); return slowly(...a); };
    await sleep(2600);
    assert(await sell() === 'SolCrypt denied the request' && await b.why() === 'refused', `slow: ${await b.why()}`);
    b.answer = slowly;
  });

  await step('the new app under the old extension: signing in still works, and it refuses what the old window can’t show', async () => {
    await computer.install(next);
    computer.unlock();
    await sleep(2600);
    await fresh();
    assert(await page.evaluate('nostr.getPublicKey()') === me, 'key');
    await sleep(2600);
    assert(await page.evaluate((e) => nostr.signEvent(e).then(() => 'signed', (x) => x.message), sold()) === 'SolCrypt denied the request', 'signed something it couldn’t show');
    assert(await b.why() === 'refused', await b.why());
  });

  // Reload itself is in scripts/test-brave-settings.py, with the extension loaded by hand: one given on the command line,
  // as here, doesn't come back from a reload.
  await step('its folder is refreshed by itself, Options says so, and a restarted Brave runs it', async () => {
    const manifest = path.join(computer.extension, 'manifest.json');
    await until(() => JSON.parse(fs.readFileSync(manifest)).version === versionOf(next), 'the folder to be refreshed', 20000);
    await b.options.bringToFront();
    await b.options.click('#check-update');
    await b.options.locator('#activate:visible').waitFor();
    assert((await b.options.locator('#update-status').innerText()).includes(`Verified on disk ${versionOf(next)}`), 'Options');
    await b.context.close();
    b = await Browser.open(computer, brave);
    b.auto = () => 'yes';
    await serve(b.context, { 'shop.example': '' });
    page = null;
    assert(b.version === versionOf(next), b.version);
    assert(await helper() === versionOf(next), `helper ${await helper()}`);
  });

  await step('and the same sale goes through: one question to share the key, one for each signature', async () => {
    await fresh();
    const from = b.questions.length;
    const r = [await sell(), await sell()];
    assert(r.join() === '30402,30402', `${r} (${await b.why()})`);
    assert(b.questions.slice(from).map((q) => q.title).join() === 'Share your public key?,Mark as sold: Test pen,Mark as sold: Test pen', b.log(from));
  });

  await step('the new extension over the old app: signing in works, and it says why the rest doesn’t', async () => {
    const other = new Computer(sol);
    try {
      await other.start(old);
      const key = other.identity();
      other.setup();
      const copy = path.join(other.home, 'copy');
      fs.cpSync(computer.extension, copy, { recursive: true });
      fs.rmSync(path.join(copy, 'solcrypt-managed.json'));
      const o = await Browser.open(other, brave, copy);
      o.auto = () => 'yes';
      await serve(o.context, { 'shop.example': '' });
      const p = await o.context.newPage();
      await p.goto(`${SITE}/`);
      await p.bringToFront();
      await p.waitForFunction('!!window.nostr');
      const r = await p.evaluate(async (e) => [await nostr.getPublicKey(), await nostr.signEvent({ ...e, kind: 1, tags: [] }).then((x) => x.kind, (x) => x.code), await nostr.signEvent(e).catch((x) => x.code)], sold());
      assert(r[0] === key && r[1] === 1 && r[2] === 'unsupported', JSON.stringify(r));
      assert(o.questions.every((q) => q.password), 'a copy without the receipt must ask for the password');
    } finally { await other.stop(); }
  });
  console.log(`${step.bad} failed`);
} catch (err) {
  step.bad = 1;
  console.log(`FAIL ${err.stack}`);
} finally {
  await computer.stop();
}
process.exit(step.bad ? 1 : 0);
