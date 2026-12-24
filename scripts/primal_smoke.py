"""Temporary PR-only production client check. Use an isolated Brave profile, static resources only."""
import re, time, signal

def primal(b,password):
    signal.alarm(100)
    print('Starting Primal static UI',flush=True)
    b.route_web_socket('**/*',lambda ws: None)
    def assets(route):
        u=route.request.url
        if route.request.method=='GET' and (u=='https://primal.net/' or re.fullmatch(r'https://primal[.]net/assets/[a-zA-Z0-9._/-]+[.](js|css)',u)):
            return route.fulfill(response=route.fetch(timeout=12000,max_redirects=0))
        route.abort()
    b.route('https://**/*',assets)
    b.route('http://**/*',lambda r:r.abort())
    inspector=b.new_page()
    inspector.goto('chrome-extension://nophamhaahdfdhocbagichcklnlnngdi/options/options.html')
    inspector.on('console',lambda m:print(m.text[:90],flush=True) if m.text.startswith('Status:') else None)
    inspector.evaluate('''() => {
        chrome.storage.onChanged.addListener(c=>{if(c.nostrLast)console.log("Status:"+c.nostrLast.newValue.code)});
        chrome.tabs.onUpdated.addListener((id,c,t)=>{if(t.url?.startsWith("https://primal.net/"))console.log("Status:"+JSON.stringify([c.status,!!c.url,!!t.pendingUrl,t.active]))});
    }''')
    for guest in [True]:
        if not guest:
            b.clear_cookies()
            # Start from the normal fresh installation state.
            previous.evaluate('localStorage.clear()')
            previous.close()
        previous=login(b,password,guest)
        previous.wait_for_timeout(3000)
    signal.alarm(0)

def login(b,password,guest):
    site=b.new_page()
    if guest: site.add_init_script("localStorage.setItem('loginType','guest')")
    print('Starting', 'manual' if guest else 'first-visit',flush=True)
    site.bring_to_front()
    site.on('pageerror',lambda err: print('Client load error', type(err).__name__,flush=True))
    site.on('framenavigated',lambda f:print('Site route',f.url.split('?')[0][:49],flush=True) if f==site.main_frame else None)
    site.on('console',lambda m:print('Observed public key request',flush=True) if m.text=='fixture:public_key' else print(m.text,flush=True) if re.fullmatch('fixture:kind [0-9]{1,5}',m.text) else None)
    site.add_init_script("""window.addEventListener('message',e=>{
        if(e.source===window && e.data?.solcryptRequest && e.data.method==='get_public_key') console.log('fixture:public_key');
        if(e.source===window && e.data?.solcryptRequest && e.data.method==='sign_event') {
            const kind=JSON.parse(e.data.event).kind;
            if(Number.isInteger(kind)) console.log('fixture:kind '+kind);
        }
    });""")
    if guest:
        site.goto('https://primal.net/',wait_until='domcontentloaded')
        site.get_by_text('Get Started',exact=True).first.click()
        site.get_by_text('Advanced login options',exact=True).first.click()
        site.get_by_text('Browser Extension',exact=True).first.click()
    start=time.monotonic()
    with b.expect_page(timeout=25000) as handle:
        if guest: site.get_by_text('Login Now',exact=True).first.click()
        else: site.goto('https://primal.net/',wait_until='domcontentloaded')
        print('Provider',site.evaluate('typeof window.nostr?.getPublicKey'),flush=True)
    page=handle.value
    page.wait_for_url('chrome-extension://nophamhaahdfdhocbagichcklnlnngdi/popup/approval.html')
    page.locator('#allow:enabled').wait_for()
    assert page.inner_text('#origin')=='https://primal.net'
    assert 'get_public_key' in page.inner_text('#method')
    print('Production Primal popup ms',round(1000*(time.monotonic()-start)),flush=True)
    key=page.locator('input[type=radio]').first.input_value()
    page.locator('input[type=radio]').first.check()
    page.wait_for_timeout(11500)
    page.fill('#password',password)
    page.click('#retry')
    site.wait_for_function('k=>localStorage.pubkey===k',arg=key,timeout=10000)
    assert site.evaluate("localStorage.loginType==='extension'")
    site.wait_for_timeout(5000)
    print('Delayed production login',site.evaluate('k=>localStorage.pubkey===k',key),'extra prompts',len([x for x in b.pages if '/popup/approval.html' in x.url]),flush=True)
    return site

def reference(p):
    import tempfile,os,zipfile,hashlib
    from pathlib import Path as P
    with tempfile.TemporaryDirectory() as d:
        try:runref(p,d)
        except Exception as e:print('Reference blocked',type(e).__name__,e.__traceback__.tb_next.tb_lineno,flush=True)

def runref(p,d):
    import tempfile,os,zipfile,hashlib
    from pathlib import Path as P
    h=P(d)
    crx=h/'ref.crx'
    import subprocess
    subprocess.run(['curl','-fsSL','--proto','=https','--max-time','35','https://clients2.google.com/service/update2/crx?response=redirect&prodversion=143.0.0.0&acceptformat=crx3&x=id%3Dkpgefcfmnafjgpblomihpgmejjdanjjp%26installsource%3Dondemand%26uc','-o',str(crx)],check=True)
    assert hashlib.sha256(crx.read_bytes()).hexdigest()=='a96fa0b233ccc067c8ad0f90a08c0a903b79a09f3f95b5bb442e818c7caa3c05'
    ext=h/'ext'
    with zipfile.ZipFile(crx) as z:
        for n in z.namelist():
            if not n.startswith('_metadata/'): z.extract(n,ext)
    b=p.chromium.launch_persistent_context(str(h/'profile'),executable_path=os.environ['UPDATE_CHROME'],headless=True,service_workers='block',env=dict(HOME=d,PATH='/usr/bin:/bin'),args=['--disable-extensions-except='+str(ext),'--load-extension='+str(ext),'--host-resolver-rules=MAP * ~NOTFOUND','--disable-background-networking'])
    b.set_default_timeout(20000)
    def assets(route):
        u=route.request.url
        if route.request.method=='GET' and (u=='https://primal.net/' or re.fullmatch(r'https://primal[.]net/assets/[a-zA-Z0-9._/-]+[.](js|css)',u)):
            return route.fulfill(response=route.fetch(timeout=12000,max_redirects=0))
        route.abort()
    b.route('http://**/*',lambda r:r.abort())
    b.route('https://**/*',assets)
    b.route_web_socket('**/*',lambda ws:None)
    w=(b.service_workers or [b.wait_for_event('serviceworker')])[0]
    o=b.new_page()
    o.goto(w.url.rsplit('/',1)[0]+'/options.html')
    o.get_by_role('button',name='generate',exact=True).click()
    o.get_by_role('button',name=re.compile('save',re.I)).first.click()
    o.wait_for_timeout(700)
    print('nos2x generated disposable key',flush=True)
    site=b.new_page()
    site.add_init_script("localStorage.setItem('loginType','guest')")
    site.goto('https://primal.net/',wait_until='domcontentloaded')
    for text in ['Get Started','Advanced login options','Browser Extension']:
        site.get_by_text(text,exact=True).first.click()
    with b.expect_page() as popup:site.get_by_text('Login Now',exact=True).first.click()
    ui=popup.value
    ui.get_by_text('authorize just this',exact=True).wait_for()
    ui.wait_for_timeout(11500)
    ui.get_by_text('authorize just this',exact=True).click(no_wait_after=True)
    site.wait_for_timeout(5200)
    print('11.5s approval account stored, login type extension, additional prompts:',site.evaluate("!!localStorage.pubkey"),site.evaluate("localStorage.loginType==='extension'"),len([t for t in b.pages if 'prompt' in t.url]))
    b.close()
