#!/usr/bin/env python3
"""Nidaa: small school pickup pilot. Python 3.10+, standard library."""
import os, sqlite3, secrets, hashlib, hmac, json, time, math, threading, csv, io
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse
from datetime import datetime
from zoneinfo import ZoneInfo
from http.cookies import SimpleCookie
BASE=Path(__file__).resolve().parent
DB=Path(os.environ.get('NIDAA_DB',str(BASE/'nidaa.db')))
DEMO=os.environ.get('NIDAA_DEMO','1')=='1'
SECURE=os.environ.get('NIDAA_SECURE_COOKIE','0')=='1'
from datetime import timezone, timedelta
TZ=timezone(timedelta(hours=3))

def today():
    return datetime.now(TZ).strftime('%Y-%m-%d') if TZ else datetime.now().strftime('%Y-%m-%d')
def connect():
    c=sqlite3.connect(DB,timeout=10); c.row_factory=sqlite3.Row; c.execute('PRAGMA foreign_keys=ON'); return c
def hashpass(s,salt=None):
    salt=salt or secrets.token_hex(16); return salt+':'+hashlib.pbkdf2_hmac('sha256',s.encode(),bytes.fromhex(salt),200000).hex()
def checkpass(s,stored):
    return hmac.compare_digest(hashpass(s,stored.split(':')[0]),stored)
def init():
    with connect() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL, password TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS students(id INTEGER PRIMARY KEY, name TEXT NOT NULL, grade TEXT NOT NULL, gate TEXT NOT NULL, parent_id INTEGER NOT NULL REFERENCES users(id));
        CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY, student_id INTEGER NOT NULL REFERENCES students(id), day TEXT NOT NULL, status TEXT NOT NULL, code TEXT NOT NULL, created INTEGER NOT NULL, updated INTEGER NOT NULL, received_by TEXT DEFAULT '', UNIQUE(student_id,day));
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, uid INTEGER REFERENCES users(id), expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);''')
        if not c.execute('SELECT 1 FROM users WHERE role="admin"').fetchone():
            admin=os.environ.get('NIDAA_ADMIN_PASSWORD'); display=os.environ.get('NIDAA_DISPLAY_PASSWORD')
            if not DEMO and (not admin or not display or min(len(admin),len(display))<12): raise SystemExit('Set NIDAA_ADMIN_PASSWORD and NIDAA_DISPLAY_PASSWORD (12+ characters). Use a new database for production.')
            for u,n,r,p in [('admin','إدارة المدرسة','admin',admin or 'admin-demo'),('display','شاشة النداء','display',display or 'display-demo')]:
                c.execute('INSERT INTO users(username,name,role,password) VALUES(?,?,?,?)',(u,n,r,hashpass(p)))
            if DEMO:
                p=c.execute('INSERT INTO users(username,name,role,password) VALUES(?,?,?,?)',('parent','ولي أمر تجريبي','parent',hashpass('parent-demo'))).lastrowid
                c.executemany('INSERT INTO students(name,grade,gate,parent_id) VALUES(?,?,?,?)',[(n,g,b,p) for n,g,b in [('طالبة تجريبية ١','الأول الثانوي','البوابة ١'),('طالبة تجريبية ٢','الثالث الثانوي','البوابة ٢')]])
            c.execute('INSERT OR REPLACE INTO settings VALUES(?,?)',('demo','1' if DEMO else '0'))
        stored=c.execute('SELECT value FROM settings WHERE key="demo"').fetchone()
        if not DEMO and stored and stored[0]=='1': raise SystemExit('Demo database cannot be used in non-demo mode. Choose a new NIDAA_DB.')

def query(c,sql,params=()): return [dict(x) for x in c.execute(sql,params)]
def get_settings(c):
    d={r['key']:r['value'] for r in c.execute('SELECT * FROM settings')}; return {'gps':d.get('gps')=='1','lat':float(d.get('lat','0')),'lon':float(d.get('lon','0')),'radius':int(d.get('radius','300'))}
def distance(a,b,x,y):
    p=math.pi/180; h=math.sin((x-a)*p/2)**2+math.cos(a*p)*math.cos(x*p)*math.sin((y-b)*p/2)**2; return 6371000*2*math.asin(min(1,math.sqrt(h)))
LOCK=threading.Lock(); attempts={}
BASEQ='''SELECT r.id,r.student_id,r.status,r.code,r.created,r.updated,r.received_by,s.name,s.grade,s.gate,u.name AS parent_name FROM requests r JOIN students s ON s.id=r.student_id JOIN users u ON s.parent_id=u.id WHERE r.day=?'''
class Handler(BaseHTTPRequestHandler):
    def log_message(self,fmt,*args): print(fmt%args)
    def reply(self,obj,status=200,headers=None):
        b=json.dumps(obj,ensure_ascii=False).encode(); self.send_response(status); self.send_header('Content-Type','application/json; charset=utf-8'); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff');
        for k,v in (headers or {}).items(): self.send_header(k,v)
        self.end_headers(); self.wfile.write(b)
    def cookie(self,token='',age=0): return f'nidaa={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}'+('; Secure' if SECURE else '')
    def token(self):
        try:
            co=SimpleCookie(self.headers.get('Cookie','')); return co['nidaa'].value if 'nidaa' in co else ''
        except Exception: return ''
    def user(self,c): return c.execute('SELECT u.id,u.username,u.name,u.role FROM sessions s JOIN users u ON u.id=s.uid WHERE s.token=? AND s.expires>?',(self.token(),int(time.time()))).fetchone()
    def do_GET(self): self.handle_request(False)
    def do_POST(self): self.handle_request(True)
    def handle_request(self,post):
        path=urlparse(self.path).path
        try:
            if not post and path=='/':
                b=(BASE/'index.html').read_bytes(); self.send_response(200); self.send_header('Content-Type','text/html; charset=utf-8'); self.send_header('Cache-Control','no-store'); self.send_header('X-Frame-Options','DENY'); self.send_header('X-Content-Type-Options','nosniff'); self.end_headers(); self.wfile.write(b); return
            if not path.startswith('/api/'): return self.reply({'error':'المسار غير موجود'},404)
            data={}
            if post:
                size=int(self.headers.get('Content-Length','0'))
                if size>100000: return self.reply({'error':'الطلب كبير'},413)
                if not self.headers.get('Content-Type','').startswith('application/json'): return self.reply({'error':'نوع الطلب غير مقبول'},415)
                data=json.loads(self.rfile.read(size) or b'{}')
            with connect() as c:
                if path=='/api/info' and not post: return self.reply({'demo':DEMO})
                if path=='/api/login' and post:
                    username=str(data.get('username','')).strip()[:80]; pw=str(data.get('password',''))[:256]; ip=self.client_address[0]; k=(ip,username); now=time.time()
                    with LOCK:
                        a=[t for t in attempts.get(k,[]) if now-t<300]; attempts[k]=a
                        if len(a)>=8: return self.reply({'error':'محاولات كثيرة، حاول بعد خمس دقائق'},429)
                        a.append(now)
                    u=c.execute('SELECT * FROM users WHERE username=?',(username,)).fetchone()
                    if not u or not checkpass(pw,u['password']): return self.reply({'error':'اسم المستخدم أو كلمة المرور غير صحيحة'},401)
                    token=secrets.token_urlsafe(32); c.execute('DELETE FROM sessions WHERE expires<?',(int(now),)); c.execute('INSERT INTO sessions VALUES(?,?,?)',(token,u['id'],int(now)+43200)); c.commit();
                    with LOCK: attempts.pop(k,None)
                    return self.reply({'ok':True},headers={'Set-Cookie':self.cookie(token,43200)})
                u=self.user(c)
                if not u: return self.reply({'error':'يرجى تسجيل الدخول'},401)
                role=u['role']; uid=u['id']; day=today(); now=int(time.time())
                if path=='/api/logout' and post:
                    c.execute('DELETE FROM sessions WHERE token=?',(self.token(),)); c.commit(); return self.reply({'ok':True},headers={'Set-Cookie':self.cookie()})
                if path=='/api/qr' and not post and role=='parent':
                    from urllib.parse import parse_qs
                    rid=parse_qs(urlparse(self.path).query).get('id',[''])[0]
                    r=c.execute('SELECT r.code FROM requests r JOIN students s ON s.id=r.student_id WHERE r.id=? AND r.day=? AND s.parent_id=? AND r.status IN ("pending","called","ready")',(rid,day,uid)).fetchone()
                    if not r: return self.reply({'error':'غير مصرح'},403)
                    try:
                        import qrcode
                        import qrcode.image.svg
                    except ImportError: return self.reply({'error':'ميزة QR تحتاج تثبيت qrcode'},503)
                    image=qrcode.make(r['code'],image_factory=qrcode.image.svg.SvgPathImage,box_size=5,border=4); out=io.BytesIO(); image.save(out); b=out.getvalue()
                    self.send_response(200); self.send_header('Content-Type','image/svg+xml'); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.end_headers(); self.wfile.write(b); return
                if path=='/api/state' and not post:
                    s=get_settings(c); result={'user':dict(u),'day':day,'settings':s if role=='admin' else {'gps':s['gps']},'students':[],'requests':[],'parents':[]}
                    if role=='parent':
                        result['students']=query(c,'SELECT id,name,grade,gate FROM students WHERE parent_id=?',(uid,)); result['requests']=query(c,BASEQ+' AND s.parent_id=? ORDER BY r.created,r.id',(day,uid))
                    elif role=='admin':
                        result['students']=query(c,'SELECT * FROM students ORDER BY name'); result['parents']=query(c,'SELECT id,username,name FROM users WHERE role="parent" ORDER BY name'); result['requests']=query(c,BASEQ+' ORDER BY r.created,r.id',(day,));
                        for r in result['requests']: r.pop('code',None)
                    else:
                        result['requests']=query(c,BASEQ+' AND r.status="called" ORDER BY r.created,r.id',(day,));
                        result['requests']=[{k:r[k] for k in ('id','name','grade','gate','created','status')} for r in result['requests']]
                    return self.reply(result)
                if path=='/api/request' and post and role=='parent':
                    ids=data.get('ids',[]); settings=get_settings(c)
                    if not isinstance(ids,list) or not ids or len(ids)>50: return self.reply({'error':'اختر طالباً'},400)
                    if settings['gps']:
                        try:
                            a,b,accuracy=[float(data[x]) for x in ('lat','lon','accuracy')]; valid=all(math.isfinite(x) for x in (a,b,accuracy)) and -90<=a<=90 and -180<=b<=180 and 0<=accuracy<=settings['radius'] and distance(a,b,settings['lat'],settings['lon'])<=settings['radius']
                        except Exception: valid=False
                        if not valid: return self.reply({'error':'تعذر التحقق من قربك من المدرسة؛ تواصل مع الإدارة'},400)
                    for i in set(ids):
                        if not c.execute('SELECT 1 FROM students WHERE id=? AND parent_id=?',(i,uid)).fetchone(): return self.reply({'error':'طلب غير مصرح'},403)
                    for i in set(ids):
                        code=str(secrets.randbelow(900000)+100000); c.execute('''INSERT INTO requests(student_id,day,status,code,created,updated) VALUES(?,?,?,?,?,?) ON CONFLICT(student_id,day) DO UPDATE SET status='pending',code=excluded.code,created=excluded.created,updated=excluded.updated,received_by='' WHERE requests.status='cancelled' ''',(i,day,'pending',code,now,now))
                    c.commit(); return self.reply({'ok':True})
                if path=='/api/cancel' and post and role=='parent':
                    c.execute('UPDATE requests SET status="cancelled",updated=? WHERE id=? AND day=? AND status IN ("pending","called","ready") AND student_id IN (SELECT id FROM students WHERE parent_id=?)',(now,data.get('id'),day,uid)); c.commit(); return self.reply({'ok':True})
                if role!='admin': return self.reply({'error':'غير مصرح'},403)
                if path=='/api/status' and post:
                    r=c.execute('SELECT * FROM requests WHERE id=? AND day=?',(data.get('id'),day)).fetchone(); target=data.get('status'); transitions={'pending':['called','cancelled'],'called':['ready','cancelled'],'ready':['delivered','cancelled']}
                    if not r or target not in transitions.get(r['status'],[]): return self.reply({'error':'تغيرت حالة الطلب، حدّث الصفحة'},409)
                    receiver=''
                    if target=='delivered':
                        receiver=str(data.get('receiver','')).strip()[:120]; code=str(data.get('code','')).strip();
                        if not receiver or not data.get('verified'): return self.reply({'error':'تحقق من المستلم وسجل اسمه'},400)
                        k=('delivery',uid,r['id']); t=time.time()
                        with LOCK:
                            a=[x for x in attempts.get(k,[]) if t-x<300]; attempts[k]=a
                            if len(a)>=8: return self.reply({'error':'محاولات كثيرة، حاول لاحقاً'},429)
                            if not hmac.compare_digest(code,r['code']): a.append(t); return self.reply({'error':'رمز الاستلام غير صحيح'},400)
                    changed=c.execute('UPDATE requests SET status=?,updated=?,received_by=? WHERE id=? AND status=?',(target,now,receiver,r['id'],r['status'])).rowcount; c.commit(); return self.reply({'ok':True}) if changed else self.reply({'error':'تغيرت حالة الطلب'},409)
                if path=='/api/parent' and post:
                    name=str(data.get('name','')).strip()[:120]; username=str(data.get('username','')).strip()[:80]; password=str(data.get('password',''))
                    if not name or not username or not 12<=len(password)<=128: return self.reply({'error':'الاسم واسم المستخدم وكلمة مرور من 12 حرفاً على الأقل مطلوبة'},400)
                    c.execute('INSERT INTO users(username,name,role,password) VALUES(?,?,?,?)',(username,name,'parent',hashpass(password))); c.commit(); return self.reply({'ok':True})
                if path=='/api/student' and post:
                    fields=[str(data.get(k,'')).strip()[:120] for k in ('name','grade','gate')]; p=data.get('parent_id')
                    if not all(fields) or not c.execute('SELECT 1 FROM users WHERE id=? AND role="parent"',(p,)).fetchone(): return self.reply({'error':'أكمل بيانات الطالب وولي الأمر'},400)
                    c.execute('INSERT INTO students(name,grade,gate,parent_id) VALUES(?,?,?,?)',(*fields,p)); c.commit(); return self.reply({'ok':True})
                if path=='/api/settings' and post:
                    a,b,r=float(data.get('lat',0)),float(data.get('lon',0)),int(data.get('radius',300));
                    if not all(map(math.isfinite,(a,b))) or not (-90<=a<=90 and -180<=b<=180 and 50<=r<=2000): return self.reply({'error':'إحداثيات أو نطاق غير صالح'},400)
                    if data.get('gps') and a==0 and b==0: return self.reply({'error':'حدد موقع المدرسة أولاً'},400)
                    c.executemany('INSERT OR REPLACE INTO settings VALUES(?,?)',[(k,str(v)) for k,v in [('gps',int(bool(data.get('gps')))),('lat',a),('lon',b),('radius',r)]]); c.commit(); return self.reply({'ok':True})
                return self.reply({'error':'المسار غير موجود'},404)
        except sqlite3.IntegrityError: return self.reply({'error':'البيانات مكررة أو غير صالحة'},400)
        except (ValueError,TypeError,KeyError): return self.reply({'error':'بيانات غير صالحة'},400)
        except Exception as e: print(repr(e)); return self.reply({'error':'حدث خطأ في الخادم'},500)
if __name__=='__main__':
    init(); host=os.environ.get('NIDAA_HOST','0.0.0.0'); port=int(os.environ.get('PORT','8000')); print(f'Nidaa: http://localhost:{port} | demo={DEMO}'); ThreadingHTTPServer((host,port),Handler).serve_forever()
