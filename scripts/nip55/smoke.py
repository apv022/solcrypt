"""CI-only Android UI test. No screenshots or raw vault, key or intent logs."""
import re, subprocess, time, xml.etree.ElementTree as ET

def shell(*args):
    return subprocess.check_output(['adb','shell',*map(str,args)],timeout=25).decode()
def ui():
    raw=shell('uiautomator','dump','/sdcard/fixture.xml')
    if 'dumped' not in raw: return []
    return [x.attrib for x in ET.fromstring(shell('cat','/sdcard/fixture.xml')).iter('node')]
def label(n):
    return n['text'] or n['content-desc']
def find(pattern,tries=5):
    for _ in range(tries):
        nodes=ui()
        for n in nodes:
            if re.search(pattern,label(n),re.I): return n
        time.sleep(.4)
    print('Controls',[(n['class'].split('.')[-1],label(n)[:55]) for n in nodes if label(n) and len(label(n))<56 and not n.get('password')=='true'][:18])
    raise AssertionError(pattern)
def tap(n):
    x,y,a,b=map(int,re.findall(r'\d+',n['bounds']))
    shell('input','tap',(x+a)//2,(y+b)//2)
def click(s): tap(find(s))
def password():
    tap(next(x for x in ui() if x['class']=='android.widget.EditText'))
    shell('input','text','DisposableOnly56')
    shell('input','keyevent',111)
def approve():
    password()
    click('Approve once')
shell('am','start','-W','-n','app.solcrypt/.MainActivity')
find('Unlock')
password()
click('^Unlock$')
click(r'^\+\s*New$')
click('^New Nostr identity$')
find('Create a new Nostr identity')
password()
click('^Create identity$')
find('Nostr identity created')
find('^npub1')
click('^Done$')
print('PASS Android New Nostr identity',flush=True)
shell('am','start','-W','-n','test.nip55/.Client')
find('Share a public key')
click('^Cancel$')
find('Share a public key')
approve()
find('Sign one public text note')
approve()
find('Replace your public profile')
find('name = "demo"')
approve()
find('NIP55 passed')
print('PASS separate Android package discovery, denial, login, browser rejection, unsupported, malformed, kind 1 and profile',flush=True)
shell('monkey','-p','com.vitorpamplona.amethyst','1')
time.sleep(4)
find('Login with SolCrypt',10)
nodes=ui()
for n in nodes:
    if n['checkable']=='true' and n['checked']=='false' and n['class'].endswith('CheckBox'):
        tap(n)
        break
click('Login with SolCrypt')
find('Share a public key')
find('android:com.vitorpamplona.amethyst:')
approve()
time.sleep(4)
assert any(n['package']=='com.vitorpamplona.amethyst' for n in ui())
print('PASS installed Amethyst foreground login handoff')
