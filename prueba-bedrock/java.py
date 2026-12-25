import socket,threading,json,sys,os
def vi(n):
    o=b''
    while True:
        b=n&127;n>>=7
        if n: o+=bytes([b|128])
        else: return o+bytes([b])
def rv(s):
    v=0
    for i in range(5):
        b=s.recv(1)
        if not b: raise EOFError
        v|=(b[0]&127)<<(7*i)
        if b[0]<128: return v
def rp(s):
    n=rv(s);b=b''
    while len(b)<n:
        c=s.recv(n-len(b))
        if not c: raise EOFError
        b+=c
    return b
def serve(port,name):
    l=socket.create_server(('127.0.0.1',port))
    def one(c):
        try:
            rp(c);rp(c); j=json.dumps({"description":name}).encode(); p=b'\0'+vi(len(j))+j; c.sendall(vi(len(p))+p)
            q=rp(c); c.sendall(vi(len(q))+q)
        except EOFError: pass
        c.close()
    while True:
        c,_=l.accept(); threading.Thread(target=one,args=(c,),daemon=True).start()
def ping(host,extra=''):
    try:
        s=socket.create_connection(('192.168.100.5',25599),5); s.settimeout(5)
        h=(host+extra).encode(); p=b'\0'+vi(770)+vi(len(h))+h+b'\x63\xdd'+b'\x01'
        d=vi(len(p))+p; s.sendall(d[:3]); s.sendall(d[3:]+b'\x01\0')
        r=rp(s); n=r[1:]; s.sendall(b'\x09\x01'+b'12345678'); pong=rp(s)
        return n[1:].decode()+(' pong ok' if pong==b'\x0112345678' else ' BAD')
    except Exception as e: return 'cerrado '+type(e).__name__
if __name__=='__main__':
    for p,n in((25701,'JavaAlfa'),(25702,'JavaBeta')): threading.Thread(target=serve,args=(p,n),daemon=True).start()
    import time; time.sleep(.3)
    print('java alfa ',ping('alfa.xero.lol')); print('java beta ',ping('Beta.Xero.LOL.','\0FML3\0')); print('java nadie',ping('nadie.xero.lol'))
    s=socket.create_connection(('192.168.100.5',25599)); s.sendall(b'GET / HTTP/1.1\r\n\r\n'); s.settimeout(6); print('java basura', s.recv(10) or 'cerrado')
