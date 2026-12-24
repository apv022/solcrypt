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
    for guest in [True,False]:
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
    site.on('console',lambda m:print('Observed public key request',flush=True) if m.text=='fixture:public_key' else None)
    site.add_init_script("""window.addEventListener('message',e=>{
        if(e.source===window && e.data?.solcryptRequest && e.data.method==='get_public_key') console.log('fixture:public_key');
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
    if not guest: page.wait_for_timeout(1200)
    page.fill('#password',password)
    page.click('#allow')
    site.wait_for_function('k=>localStorage.getItem("pubkey")===k',arg=key,timeout=6000)
    print('PASS production Primal extension login accepted, static assets only',flush=True)
    return site
