"""Only run against disposable device B under CI's private X server."""
import json, os, shutil, subprocess, sys, time
from pathlib import Path
from playwright.sync_api import sync_playwright

home = Path.home()
assert os.environ.get('GITHUB_ACTIONS') == 'true' and home.name == 'homeB' and home.parent.name.startswith('solcrypt-e2e.')
profile = home / '.config/BraveSoftware/Brave-Browser'
profile.mkdir(parents=True, exist_ok=True)
managed = home / '.solcrypt-extension/current'
app = 'http://solcrypt.localhost:' + sys.argv[1]
extension = 'chrome-extension://nophamhaahdfdhocbagichcklnlnngdi/options/options.html'
password = 'e2e master password 2'

def setup(browser, version, deny=False):
    ui = browser.new_page()
    ui.goto(app)
    ui.locator('[data-view="settings"]').first.click()
    button = ui.locator('[data-s=desktop]')
    assert button.is_enabled()
    button.evaluate('b=>b.click()')
    assert not ui.locator('.dlg-form').count()
    button.click()
    ui.fill('.dlg-form input[name=p1]',password)
    ui.click('.dlg-form button[type=submit]')
    try:
        win = subprocess.check_output(['xdotool','search','--sync','--onlyvisible','--name','^SolCrypt extension$'],timeout=12).decode().splitlines()[0]
    except subprocess.TimeoutExpired:
        print(ui.inner_text('#desktop-status'),flush=True)
        raise
    time.sleep(.6)
    keys=['Escape'] if deny else ['Right','Return']
    subprocess.run(['xdotool','windowfocus',win,'key',*keys],check=True)
    ui.locator('[data-s=desktop]:enabled').wait_for()
    print('Settings',ui.inner_text('#desktop-status'),flush=True)
    if deny:
        assert not managed.exists() and not (profile/'NativeMessagingHosts/app.solcrypt.native.json').exists()
    else:
        assert ui.inner_text('#desktop-path')==str(managed)
        assert json.loads((managed/'manifest.json').read_text())['version']==version
        assert (profile/'NativeMessagingHosts/app.solcrypt.native.json').exists()
    ui.close()

def load(manager, folder):
    manager.bring_to_front()
    manager.goto('brave://extensions/')
    dev=manager.locator('extensions-toolbar #devMode')
    if dev.get_attribute('aria-pressed')!='true' and dev.get_attribute('aria-checked')!='true':
        dev.click()
    manager.locator('extensions-toolbar #loadUnpacked').click(no_wait_after=True)
    manager.wait_for_timeout(1600)
    def key(*args):
        subprocess.run(['xdotool',*args],check=True)
        manager.wait_for_timeout(600)
    key('key','ctrl+l')
    key('type','--delay','15',str(folder))
    key('key','Return')
    if 'Select the extension directory' in subprocess.check_output(['xdotool','getactivewindow','getwindowname']).decode():
        key('key','alt+o')
    manager.wait_for_timeout(1400)
    print('Extension manager',manager.locator('extensions-item').all_inner_texts(),flush=True)
    assert manager.locator('extensions-item').filter(has_text='SolCrypt').count()==1

def verify(browser, version, seed=False):
    p=browser.new_page()
    p.goto(extension)
    p.click('#test')
    p.locator('#dot.ok, #dot.bad, #dot.warn').wait_for()
    print('Native',p.inner_text('#status-text'),flush=True)
    assert p.locator('#dot.ok').count()
    session=browser.new_cdp_session(p)
    def observe(js):
        return session.send('Runtime.evaluate',dict(expression=js,awaitPromise=True,returnByValue=True))['result'].get('value')
    assert observe('chrome.runtime.getManifest().version')==version
    if seed: observe('chrome.storage.local.set({fixture:"retained"})')
    assert observe("chrome.storage.local.get('fixture')")=={'fixture':'retained'}
    p.close()

wm=subprocess.Popen(['openbox'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
with sync_playwright() as pw:
    def launch(path):
        b=pw.chromium.launch_persistent_context(str(path),executable_path=os.environ['UPDATE_BRAVE'],
            headless=False,ignore_default_args=['--disable-extensions'],args=['--disable-brave-update','--disable-background-networking'])
        b.set_default_timeout(20000)
        return b
    b=launch(profile)
    setup(b,'0.3.0',True)
    setup(b,'0.3.0')
    load(b.new_page(),managed)
    verify(b,'0.3.0',True)
    print('PASS Brave Settings first install and denial',flush=True)
    b.close()
    old=home/'old-extension'
    shutil.copytree(managed,old,ignore=shutil.ignore_patterns('solcrypt-managed.json'))
    b=launch(home/'adopt-profile')
    manager=b.new_page()
    load(manager,old)
    verify(b,'0.3.0',True)
    setup(b,'0.3.0')
    load(manager,managed)
    verify(b,'0.3.0')
    print('PASS Brave same-ID adoption and storage',flush=True)
    subprocess.run([os.environ['SOL_BIN'],'app','install',sys.argv[2]],check=True)
    for _ in range(25):
        if subprocess.run([os.environ['SOL_BIN'],'do','solcrypt.unlock','--args','-','--json'],
            input=json.dumps(dict(password=password)).encode(),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0: break
        time.sleep(1)
    else: raise AssertionError('app upgrade')
    setup(b,'0.3.1')
    manager.bring_to_front()
    manager.locator('extensions-item').filter(has_text='SolCrypt').locator('#dev-reload-button').click()
    manager.wait_for_timeout(1500)
    verify(b,'0.3.1')
    print('PASS Brave Settings update and browser reload',flush=True)
    b.close()
wm.terminate()
