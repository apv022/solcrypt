"""Temporary PR-only production client check. Use an isolated Brave profile, static resources only."""
import re, time

def primal(b,password):
    b.route_web_socket('**/*',lambda ws: ws.close())
    def assets(route):
        u=route.request.url
        if route.request.method=='GET' and (u=='https://primal.net/' or re.fullmatch(r'https://primal[.]net/assets/[a-zA-Z0-9._/-]+[.](js|css|woff2|svg|png)',u)):
            return route.continue_()
        route.abort()
    b.route('https://**/*',assets)
    b.route('http://**/*',lambda r:r.abort())
    site=b.new_page()
    site.bring_to_front()
    site.goto('https://primal.net/',wait_until='domcontentloaded')
    site.wait_for_timeout(2500)
    print('Primal UI',site.title()[:60], site.locator('body').inner_text()[:180],flush=True)
    print('Provider',site.evaluate('typeof window.nostr?.getPublicKey'),flush=True)
    site.get_by_text(re.compile(r'^log ?in$',re.I)).first.click()
    site.get_by_text('Browser Extension', exact=True).first.click()
    site.locator('body').wait_for()
    start=time.monotonic()
    with b.expect_page(timeout=12000) as handle:
        site.get_by_text('Login Now',exact=True).click()
    page=handle.value
    page.wait_for_url('chrome-extension://nophamhaahdfdhocbagichcklnlnngdi/popup/approval.html')
    page.locator('#allow:enabled').wait_for()
    assert page.inner_text('#origin')=='https://primal.net'
    assert 'get_public_key' in page.inner_text('#method')
    print('Production Primal popup ms',round(1000*(time.monotonic()-start)),flush=True)
    key=page.locator('input[type=radio]').first.input_value()
    page.locator('input[type=radio]').first.check()
    page.fill('#password',password)
    page.click('#allow')
    site.wait_for_function('k=>localStorage.getItem("pubkey")===k',arg=key,timeout=6000)
    print('PASS production Primal extension login accepted, static assets only',flush=True)
