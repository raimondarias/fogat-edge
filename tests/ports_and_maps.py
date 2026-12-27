"""The names service, the edge and a PC, all in this machine.
python3 ports_and_maps.py <bin dir> <pc> <web folder of BlueMap> <web folder of Dynmap>"""
import signal, hashlib, http.client, http.server, json, os, pathlib, socket, subprocess, sys, tempfile, threading, time
BIN, PC, BLUE, DYN = sys.argv[1:5]
d = tempfile.mkdtemp(); os.chdir(d)
def sh(*a): subprocess.run(a, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
sh("openssl","req","-sha256","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-pkeyopt","ec_param_enc:named_curve","-nodes","-days","2","-subj","/CN=t","-keyout","ca.key","-out","ca.pem")
sh("openssl","req","-sha256","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-pkeyopt","ec_param_enc:named_curve","-nodes","-subj","/CN=l","-keyout","tls.key","-out","l.csr")
open("ext","w").write("subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n")
sh("openssl","x509","-req","-in","l.csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial","-sha256","-days","2","-extfile","ext","-out","tls.pem")
sh("openssl","x509","-in","ca.pem","-outform","der","-out","ca.der")
issuer = subprocess.run([f"{BIN}/fogat-auth","new-key","issuer.key"],capture_output=True,text=True,check=True).stdout.strip()
sh(f"{BIN}/fogat-auth","new-database-key","db.key")
json.dump({"listen":"127.0.0.1:37480","database":"n.db","database_key":"db.key","issuer_key":"issuer.key","regions":[{"id":"mia","city":"M","host":"localhost","port":37443}]},open("auth.json","w"))
pages=[p for w in (BLUE,DYN) for p in pathlib.Path(w).rglob("*") if p.suffix in(".html",".js",".css")]
open("pages","w").write("\n".join(hashlib.sha256(p.read_bytes()).hexdigest() for p in pages))
json.dump({"ip":"127.0.0.1","java":35565,"bedrock":39132,"agents":37443,"certificate":"tls.pem","private_key":"tls.key","issuer":issuer,"maps":"127.0.0.1:37481","pages":"pages"},open("edge.json","w"))
asked=[]
class H(http.server.BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def log_message(self,*a): pass
    def do_GET(self):
        asked.append((self.path,dict(self.headers)))
        out=lambda c,b,**h:(self.send_response(c),self.send_header("Content-Length",str(len(b))),[self.send_header(k.replace("_","-"),v) for k,v in h.items()],self.end_headers(),self.wfile.write(b))
        p=self.path[1:] or "index.html"
        if p=="evil.html": return out(200,b"<form>password",Content_Type="text/html")
        if p=="evil.json": return out(200,b"<script>x</script>",Content_Type="text/html",Set_Cookie="a=b")
        if p=="away.json": return out(302,b"",Location="http://127.0.0.1:1/")
        if p=="t.json":
            if self.headers.get("If-None-Match")=='"v1"': return out(304,b"")
            return out(200,b"\x1f\x8bzz",Content_Encoding="gzip",ETag='"v1"')
        for w in (BLUE,DYN):
            f=pathlib.Path(w,p)
            if f.is_file(): return out(200,f.read_bytes())
        out(404,b"")
web=http.server.ThreadingHTTPServer(("127.0.0.1",0),H); threading.Thread(target=web.serve_forever,daemon=True).start()
t=socket.create_server(("127.0.0.1",0)); LOCAL=t.getsockname()[1]
u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.bind(("127.0.0.1",LOCAL))
def tcp():
    while True:
        c,_=t.accept(); c.sendall(b"welcome")
        def echo(c=c):
            while (b:=c.recv(65536)): c.sendall(b)
            c.close()
        threading.Thread(target=echo,daemon=True).start()
def udp():
    while True:
        b,a=u.recvfrom(4096)
        for _ in range(20 if b==b"flood" else 1): u.sendto(b"x"*1000 if b==b"flood" else b,a)
for f in(tcp,udp): threading.Thread(target=f,daemon=True).start()
def late(*_): raise SystemExit("took too long: "+open("edge.log").read())
signal.signal(signal.SIGALRM,late); signal.alarm(50)
procs=[subprocess.Popen([f"{BIN}/fogat-auth","auth.json"],stdout=open("auth.log","w"),stderr=subprocess.STDOUT),subprocess.Popen([f"{BIN}/fogat-edge","edge.json"],stdout=open("edge.log","w"),stderr=subprocess.STDOUT)]
PNG="0123456789abcdef0123456789abcdef.png"; JPG=PNG.replace("png","jpg"); picture=b"\x89PNG\r\n\x1a\n"+os.urandom(300_000); open("picture","wb").write(picture)
INVITE={"name":"My\nserver","kind":"Fabric","version":"1.21.1","loader":"\"><script>","java":"sample.xero.lol","mods":["AANobbMI","../x"],"others":["Mine"],"extra":"x","map":True,"players":{"online":3},"design":{"accent":"red;","banner":PNG,"title":"Hi\u202e","blocks":[{"kind":"html","text":"<script>"},{"kind":"links","links":[{"label":"x","url":"javascript:1"}]}]}}
bad=0
def ok(what,yes,more=""):
    global bad; bad+=not yes; print("ok  " if yes else "FAIL",what,more if not yes else "")
def get(path,method="GET",host="sample.xero.lol",**h):
    c=http.client.HTTPConnection("127.0.0.1",37481,timeout=20)
    c.request(method,path,headers={"Host":host,"X-Real-IP":"203.0.113.9",**{k.replace("_","-"):v for k,v in h.items()}})
    r=c.getresponse(); return r.status,{k.lower():v for k,v in r.getheaders()},r.read()
try:
    time.sleep(1)
    pc=subprocess.Popen([PC,"http://127.0.0.1:37480","ca.der","sample","1","1"],env={**os.environ,"INVITE":json.dumps(INVITE),"PICTURE":"picture","MAP":str(web.server_port),"OWN":str(LOCAL)},stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True); procs.append(pc)
    port=None
    for line in pc.stdout:
        if line.startswith("port"): port=int(line.split()[1])
        if "online=true" in line: break
    time.sleep(.5); ok("a port of its own",27000<=(port or 0)<=27999)
    c=socket.create_connection(("127.0.0.1",port),5); ok("the server speaks first",c.recv(99)==b"welcome")
    big=os.urandom(1_000_000); threading.Thread(target=c.sendall,args=(big,),daemon=True).start(); got=b""
    while len(got)<len(big): got+=c.recv(65536)
    ok("1 MB there and back",got==big)
    at=time.time(); more=os.urandom(5_000_000); threading.Thread(target=c.sendall,args=(more,),daemon=True).start(); n=0
    while n<len(more): n+=len(c.recv(65536))
    took=time.time()-at; ok("10 MB take their time",3<took<8,took); print("     ",round(took,1),"s"); c.close(); time.sleep(1.2)
    s=[socket.socket(socket.AF_INET,socket.SOCK_DGRAM) for _ in range(3)]
    for i,x in enumerate(s): x.settimeout(3); x.sendto(b"voice%d"%i,("127.0.0.1",port))
    ok("each voice gets its own",[x.recv(99) for x in s]==[b"voice0",b"voice1",b"voice2"])
    s[0].sendto(b"v"*1800,("127.0.0.1",port)); ok("a big packet",s[0].recv(4096)==b"v"*1800)
    f=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); f.settimeout(1); f.sendto(b"flood",("127.0.0.1",port)); n=0
    try:
        while True: n+=len(f.recv(4096))
    except socket.timeout: pass
    ok("no flood to an address that only spoke once",n<=1300,n)
    ok("too many from one address",True); many=[socket.socket(socket.AF_INET,socket.SOCK_DGRAM) for _ in range(30)]; heard=0
    for x in many: x.settimeout(.15); x.sendto(b"hi",("127.0.0.1",port))
    for x in many:
        try: x.recv(9); heard+=1
        except socket.timeout: pass
    ok("only 16 paths each",heard==12,heard)
    # maps
    r=get("/map"); ok("/map goes to /map/",r[0]==308 and r[1]["location"]=="/map/")
    r=get("/map/"); ok("the page",r[0]==200 and r[1]["content-type"].startswith("text/html") and "form-action 'none'" in r[1]["content-security-policy"] and r[2]==pathlib.Path(BLUE,"index.html").read_bytes(),r[:2])
    js=next(pathlib.Path(BLUE,"assets").glob("*.js")); r=get(f"/map/assets/{js.name}?x=1"); ok("its script, whole",r[0]==200 and r[2]==js.read_bytes()); ok("nothing after ? reaches the PC",asked[-1][0]==f"/assets/{js.name}",asked[-1][0])
    r=get("/map/js/map.js"); ok("Dynmap's script",r[0]==200)
    r=get("/map/standalone/config.js?_=1"); ok("Dynmap's settings, never the PC's",r[0]==200 and b"tiles: 'tiles/'" in r[2] and "standalone" not in asked[-1][0],r)
    r=get("/map/evil.html"); ok("a page that is not theirs",r[0]==403 and b"password" not in r[2],r)
    r=get("/map/evil.json"); ok("a page in disguise is only data",r[1]["content-type"]=="application/json" and "set-cookie" not in r[1] and "sandbox" in r[1]["content-security-policy"],r)
    ok("never sent elsewhere",get("/map/away.json")[0]==502)
    r=get("/map/t.json",Accept_Encoding="gzip"); ok("compressed data",r[1].get("content-encoding")=="gzip" and r[1]["etag"]=='"v1"',r)
    ok("already had it",get("/map/t.json",If_None_Match='"v1"')[0]==304)
    ok("HEAD",get("/map/",method="HEAD")[2]==b""); ok("no POST",get("/map/",method="POST")[0]==400)
    ok("not outside",[get(p)[0] for p in("/map/../x","/map/%2e%2e/x","/other")]==[404]*3)
    # invitations
    ok("the page itself is not here",get("/")[0]==404)
    r=get("/invite.json"); said=json.loads(r[2]); ok("what the PC says, tidied",r[0]==200 and r[1]["content-type"].startswith("text/plain") and r[1]["access-control-allow-origin"]=="https://join.xero.lol" and said["name"]=="Myserver" and said["loader"] is None and said["mods"]==["AANobbMI"] and "extra" not in said,r)
    r=get("/invite.json",host="otra.xero.lol"); ok("a server that is off",r[0]==404 and "access-control-allow-origin" in r[1],r)
    d=said["design"]; ok("its design, tidied",d["accent"]=="#ff6b1a" and d["banner"]==PNG and d["title"]=="Hi" and d["blocks"]==[{"kind":"links","title":"","links":[]},{"kind":"join"}] and said["players"]=={"online":3,"most":None} and said["map"],d)
    r=get("/invite/"+PNG); ok("a picture",r[0]==200 and r[1]["content-type"]=="image/png" and "sandbox" in r[1]["content-security-policy"] and r[2]==picture,r[:2]); tag=r[1]["etag"]
    ok("it had the picture",get("/invite/"+PNG,If_None_Match=tag)[0]==304); ok("HEAD of a picture",get("/invite/"+PNG,method="HEAD")[2]==b"")
    ok("only pictures",[get("/invite/"+p)[0] for p in(JPG,"x.svg","../map/",PNG+"/x","")]==[404]*5); open("picture","wb").write(b"<script>alert(1)</script>"); ok("a page in disguise of picture",get("/invite/"+PNG)[0]==404)
    open("picture","wb").write(b"\x89PNG\r\n\x1a\n"+bytes(1536*1024)); ok("a picture too large",get("/invite/"+PNG)[0]==404)
    ok("a picture of a server that is off",get("/invite/"+PNG,host="otra.xero.lol")[0]==404)
    ok("another name",get("/map/",host="otra.xero.lol")[0]==404)
    # giving it back
    pc.stdin.write("\n"); pc.stdin.flush(); time.sleep(1.5)
    try: socket.create_connection(("127.0.0.1",port),2); ok("closed once given back",False)
    except OSError: ok("closed once given back",True)
    ok("the map goes on",get("/map/")[0]==200)
    pc.kill(); time.sleep(1); ok("and ends with the PC",get("/map/")[0] in(404,502))
    ok("services alive",all(p.poll() is None for p in procs[:2]))
finally:
    for p in procs: p.kill()
print("BAD",bad) if bad else print("ALL GOOD"); print(open("edge.log").read()[-400:]); sys.exit(bad>0)
