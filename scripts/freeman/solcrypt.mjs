// SolCrypt's real pairing and signing code (Java, through android/test's Bridge) as something a page test can talk to.
// It stands where the phone's screen would: `waits` is what a person would be shown, `yes` and `no` are their answers.
import { spawn } from 'node:child_process';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';

const android = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../android/build');

export class SolCrypt {
  constructor(skHex) {
    this.shown = []; // every question so far: { ask, title, lines, read, said }
    this.auto = false; // say yes to everything, and keep the list
    this.events = [];
    this.java = spawn('java', ['-Dstdout.encoding=UTF-8', '-Dfile.encoding=UTF-8', '-cp', `${android}/test-classes:${android}/bcprov-jdk15to18-1.87.jar`, 'app.solcrypt.core.Bridge'], { stdio: ['pipe', 'pipe', 'inherit'] });
    this.wake = new Set();
    readline.createInterface({ input: this.java.stdout }).on('line', (l) => {
      const m = JSON.parse(l);
      this.events.push(m);
      if (m.me) this.pubkey = m.me;
      if (m.ask !== undefined) { this.shown.push(m); if (this.auto) this.yes(m); }
      for (const w of this.wake) w();
    });
    this.tell(`key ${skHex}`);
  }

  tell(line) { this.java.stdin.write(`${line}\n`); }
  async open(uri) { this.tell(`open ${uri}`); await this.until(() => this.events.find((e) => e.paired), 'pairing'); }
  yes(q) { q.said = 'yes'; this.tell(`yes ${q.ask}`); }
  no(q) { q.said = 'no'; this.tell(`no ${q.ask}`); }
  get waits() { return this.shown.filter((q) => !q.said); }

  until(fn, why, ms = 12000) {
    return new Promise((ok, fail) => {
      const look = () => { const v = fn(); if (v) { clearTimeout(t); this.wake.delete(look); ok(v); } };
      const t = setTimeout(() => { this.wake.delete(look); fail(new Error(`SolCrypt: waited for ${why}. Shown: ${JSON.stringify(this.shown.slice(-3))}`)); }, ms);
      this.wake.add(look);
      look();
    });
  }

  /** The next question, once it's on the screen. */
  question(title) { return this.until(() => this.waits.find((q) => q.title.includes(title)), `"${title}"`); }
  close() { this.java.stdin.end('quit\n'); }
}
