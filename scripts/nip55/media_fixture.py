"""Disposable AVD only. Seed just a nonsecret upload preference before first launch.
No real profile is read. The only network exception is an adb reverse loopback port.
"""
import base64, hashlib, json, os, re, subprocess, time, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

base='http://127.0.0.1:18571'
uploaded=threading.Event()
blob=None
digest=None
mime=None

class Endpoint(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def reply(self,data,typ,head=False):
        self.send_response(200)
        self.send_header('Content-Type',typ)
        self.send_header('Content-Length',str(len(data)))
        self.end_headers()
        if not head: self.wfile.write(data)
    def do_HEAD(self): self.do_GET(True)
    def do_GET(self,head=False):
        if not digest or not self.path.startswith('/'+digest):
            self.send_error(404)
            return
        self.reply(blob,mime,head)
    def do_PUT(self):
        global blob,digest,mime
        try:
            assert self.path=='/upload'
            length=int(self.headers['Content-Length'])
            assert 0<length<=20971520
            data=self.rfile.read(length)
            h=hashlib.sha256(data).hexdigest()
            auth=self.headers['Authorization']
            assert auth.startswith('Nostr ')
            event=json.loads(base64.b64decode(auth[6:]))
            assert event['kind']==24242
            tags=dict(event['tags'])
            assert len(tags)==len(event['tags']) and tags['t']=='upload'
            assert tags['x']==h and tags['size']==str(len(data)) and int(tags['expiration'])>time.time()
            preimage=[0]+[event[k] for k in ['pubkey','created_at','kind','tags','content']]
            ident=hashlib.sha256(json.dumps(preimage,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()
            assert ident==event['id']
            subprocess.run(['java','-cp','../../android/build/bcprov-jdk15to18-1.87.jar:verify','CheckUpload'],
                input=bytes.fromhex(event['pubkey']+ident+event['sig']),check=True,timeout=12)
            blob,digest,mime=data,h,self.headers['Content-Type'].split(';')[0]
            url=base+'/'+h+'.png'
            self.reply(json.dumps(dict(url=url,sha256=h,size=len(data),type=mime,uploaded=int(time.time()))).encode(),'application/json')
            uploaded.set()
            print('PASS loopback Blossom PUT: received original matching hash, length, expiry and verified BIP340 signature',flush=True)
        except Exception as err:
            print('Loopback upload refused at check',err.__traceback__.tb_lineno,flush=True)
            self.send_error(403)

def seed(npub):
    assert os.getenv('GITHUB_ACTIONS')=='true' and re.fullmatch('npub1[a-z0-9]{58}',npub)
    def adb(*args,**kwargs):
        return subprocess.check_output(['adb',*args],timeout=30,**kwargs)
    def shell(*args): return adb('shell',*args).decode().strip()
    assert shell('getprop','ro.kernel.qemu')=='1'
    srv=ThreadingHTTPServer(('127.0.0.1',18571),Endpoint)
    threading.Thread(target=srv.serve_forever,daemon=True).start()
    adb('root')
    adb('wait-for-device')
    root='/data/user/0/com.vitorpamplona.amethyst/files'
    uid=shell('stat','-c','%u',root.rsplit('/',1)[0])
    assert uid.isdigit() and int(uid)>=10000
    # DataStore Preferences protobuf. Create only on a new, unused account.
    def field(i,value):
        n=len(value)
        assert n<16384
        return bytes([8*i+2])+ (bytes([n]) if n<128 else bytes([128+n%128,n//128])) + value
    def entry(name,value):return field(1,field(1,name.encode())+field(2,value))
    server=json.dumps(dict(name='Fixture',baseUrl=base+'/',type='Blossom'),separators=(',',':')).encode()
    data=entry('defaultFileServer',field(5,server))+entry('mirrorUploadsToAllServers',b'\x08\x00')
    path=root+'/datastore/'+npub+'.preferences_pb'
    shell('mkdir','-p',root+'/datastore')
    assert shell('if [ -e '+path+' ]; then echo exists; fi')==''
    adb('shell','set -C; cat > '+path,input=data)
    shell('chown',uid+':'+uid,root,root+'/datastore',path)
    shell('restorecon',root,root+'/datastore',path)
    adb('reverse','tcp:18571','tcp:18571')
    shell('iptables','-w','-I','OUTPUT','-m','owner','--uid-owner',uid,'-o','lo','-d','127.0.0.1','-p','tcp','--dport','18571','-j','ACCEPT')
    adb('unroot')
    adb('wait-for-device')
    adb('reverse','tcp:18571','tcp:18571')
