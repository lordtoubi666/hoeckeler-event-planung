import asyncio, base64, hashlib, json, sqlite3, sys, tempfile, types, unittest, zipfile
from pathlib import Path
from io import BytesIO
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/"src")]
from build import build
build()
import domain,runtime,store,app_auth
from prepare_import import prepare

def fixture():
    salt="0123456789abcdef"*2
    return domain._ensure_keys({"users":[{"id":"usr_a","username":"admin","role":"admin","active":True,"salt":salt,"password_hash":domain._hash_password("Test-password-very-long",salt),"password_iterations":600000},{"id":"usr_b","username":"employee","role":"employee","active":True,"person_id":"per_b"}],"people":[{"id":"per_b","name":"Test"}]})

class TestDomain(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.data=fixture()
        self.tx=runtime.Transaction(types.SimpleNamespace(),self.data,"fixture-secret"*4)
        self.context=runtime.current.set(self.tx)
        self.cookie=""
    async def asyncTearDown(self):runtime.current.reset(self.context)
    async def req(self,method,path,body=None,role="admin",cookie=None):
        if cookie is None:
            if role:
                user=next(u for u in self.data["users"] if u["id"]==("usr_a" if role=="admin" else "usr_b"))
                cookie=app_auth.issue(self.data,user).split(";",1)[0]
            else:cookie=""
        b=json.dumps(body or {}).encode()
        h=domain.Handler(path,{"Cookie":cookie,"Content-Length":str(len(b)),"Host":"staging.example","X-Forwarded-Proto":"https"},b,"test")
        await getattr(h,"do_"+method)()
        return h
    def cred(self,password="Test-password-very-long",salt="abcdef0123456789"*2):
        return {"salt":salt,"proof":hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(salt),600000).hex()}
    async def test_login_legacy_hash(self):
        credential=self.cred()
        h=await self.req("POST","/api/login",{"username":"admin","password":"Test-password-very-long","credential":credential},None)
        self.assertEqual(h.status,200);self.assertIn("Secure",h.response_headers["Set-Cookie"])
        self.assertEqual(self.data["users"][0]["password_scheme"],app_auth.SCHEME)
        self.assertNotEqual(self.data["users"][0]["password_hash"],credential["proof"])
        self.assertEqual((await self.req("POST","/api/login",{"username":"admin","proof":credential["proof"]},None)).status,200)
        for _ in range(3):
            h=await self.req("POST","/api/login",{"username":"admin","proof":"0"*64},None)
            self.assertEqual(h.status,401)
        self.assertEqual((await self.req("POST","/api/login",{"username":"admin","proof":"0"*64},None)).status,429)
    async def test_user_lifecycle(self):
        c=self.cred("employee-test-123")
        req={"username":"new_worker","role":"employee","display_name":"Synthetic Person","credential":c}
        self.assertEqual((await self.req("POST","/api/users",req,"employee")).status,403)
        self.assertEqual((await self.req("POST","/api/users",{"username":"bad","password":"plaintext"})).status,400)
        h=await self.req("POST","/api/users",req)
        self.assertEqual(h.status,201)
        uid=json.loads(h.wfile.getvalue())["id"]
        h=await self.req("POST","/api/login",{"username":"new_worker","proof":c["proof"]},None)
        self.assertEqual(h.status,200)
        cookie=h.response_headers["Set-Cookie"].split(";",1)[0]
        self.assertEqual((await self.req("GET","/api/state",role=None,cookie=cookie)).status,403)
        self.assertEqual((await self.req("GET","/api/me",role=None,cookie=cookie)).status,200)
        new=self.cred("new-worker-test-password","1234567890abcdef"*2)
        h=await self.req("POST","/api/change-password",{"current_proof":c["proof"],"credential":new},role=None,cookie=cookie)
        self.assertEqual(h.status,200)
        self.assertEqual((await self.req("GET","/api/me",role=None,cookie=cookie)).status,401)
        cookie=h.response_headers["Set-Cookie"].split(";",1)[0]
        self.assertEqual((await self.req("GET","/api/state",role=None,cookie=cookie)).status,200)
        self.assertEqual((await self.req("POST","/api/events",{"name":"Denied"},role=None,cookie=cookie)).status,403)
        self.assertEqual((await self.req("POST","/api/logout",role=None,cookie=cookie)).status,200)
        self.assertEqual((await self.req("GET","/api/me",role=None,cookie=cookie)).status,401)
        h=await self.req("POST","/api/login",{"username":"new_worker","proof":new["proof"]},None)
        cookie=h.response_headers["Set-Cookie"].split(";",1)[0]
        self.assertEqual((await self.req("PATCH","/api/users/"+uid,{"active":False})).status,200)
        self.assertEqual((await self.req("GET","/api/me",role=None,cookie=cookie)).status,401)
    async def test_session_and_backup(self):
        signed="hes_session="+domain._sign({"uid":"usr_a","exp":9999999999})
        self.assertEqual((await self.req("GET","/api/me",role=None,cookie=signed)).status,401)
        h=await self.req("GET","/api/backup")
        self.assertEqual(h.status,200)
        data=json.loads(h.wfile.getvalue())
        self.assertNotIn("_app_sessions",data)
        self.assertNotIn("_app_throttle",data)
    async def test_invitation_acceptance(self):
        h=await self.req("POST","/api/invites",{"email":"synthetic@example.test","role":"manager","display_name":"Synthetic Manager"})
        self.assertEqual(h.status,201)
        token=json.loads(h.wfile.getvalue())["link"].rsplit("/",1)[-1]
        body={"token":token,"username":"manager","display_name":"Synthetic Manager","credential":self.cred()}
        h=await self.req("POST","/api/accept-invite",body,None)
        self.assertEqual(h.status,200)
        self.assertEqual(json.loads(h.wfile.getvalue())["user"]["role"],"manager")
        self.assertEqual((await self.req("POST","/api/accept-invite",body,None)).status,410)
    async def test_event_and_access(self):
        body={"name":"Test Event","start_date":"2027-02-01","end_date":"2027-02-01"}
        self.assertEqual((await self.req("POST","/api/events",body,"employee")).status,403)
        h=await self.req("POST","/api/events",body)
        self.assertEqual(h.status,201);self.assertTrue(self.tx.dirty)
        self.assertEqual(len(self.data["events"]),1)
        self.data["settings"]["smtp_password"]="private"
        h=await self.req("GET","/api/state",role="employee")
        data=json.loads(h.wfile.getvalue());self.assertEqual(data["events"],[])
        self.assertNotIn("smtp_password",data["settings"])
        h=await self.req("GET","/api/export.xlsx")
        self.assertEqual(h.status,200)
        with zipfile.ZipFile(BytesIO(h.wfile.getvalue())) as z:self.assertIn("xl/worksheets/sheet1.xml",z.namelist())
        self.assertEqual((await self.req("GET","/api/state",role=None)).status,401)
    async def test_documents(self):
        files={}
        async def put(e,n,p):files[runtime.key(e,n)]=p
        async def get(e,n):return files.get(runtime.key(e,n))
        from unittest.mock import patch
        self.data["events"].append({"id":"evt_test","name":"Test","status":"published","documents":[]})
        with patch.object(domain,"await_file_write",put),patch.object(domain,"await_file_read",get):
            h=await self.req("POST","/api/event-documents",{"event_id":"evt_test","mime_type":"application/pdf","name":"test.pdf","content_base64":base64.b64encode(b"%PDF-fixture").decode(),"employee_visible":False})
            self.assertEqual(h.status,201);d=json.loads(h.wfile.getvalue())
            url="/api/event-documents/evt_test/"+d["id"]
            self.assertEqual((await self.req("GET",url,role="employee")).status,403)
            download=await self.req("GET",url)
            self.assertEqual(download.wfile.getvalue(),b"%PDF-fixture")
            self.assertEqual((await self.req("DELETE","/api/event-documents/"+d["id"])).status,200)
            self.assertEqual(len(self.tx.deletes),1)

class TestStaticShell(unittest.TestCase):
    def test_bundled_assets_identical_to_reviewed_public_files(self):
        from bundled_assets import ASSETS
        self.assertEqual(set(ASSETS),{"/"+p.name for p in (ROOT/"public").iterdir() if p.is_file()})
        for path,(mime,payload) in ASSETS.items():
            self.assertEqual(payload,(ROOT/"public"/path[1:]).read_bytes())
            self.assertTrue(mime)
        self.assertNotIn("[assets]",(ROOT/"wrangler.toml").read_text())

class TestImport(unittest.TestCase):
    def test_backup_exact_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);data=fixture()
            data["unknown_future_field"]={"test":"O'Neil 🐱"}
            backup=root/"backup.json";backup.write_text(json.dumps(data))
            prepare(backup,root/"uploads",root/"import")
            db=sqlite3.connect(":memory:")
            db.executescript((ROOT/"migrations/0001_state.sql").read_text())
            sql=(root/"import/seed.sql").read_text()
            db.executescript(sql)
            self.assertEqual(json.loads("".join(r[0] for r in db.execute("SELECT payload FROM state_chunks ORDER BY seq"))),data)
            with self.assertRaises(sqlite3.IntegrityError):db.executescript(sql)
            self.assertEqual(json.loads("".join(r[0] for r in db.execute("SELECT payload FROM state_chunks ORDER BY seq"))),data)
    def test_missing_file_blocks(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);data=fixture()
            data["events"]=[{"id":"evt_a","documents":[{"stored_name":"a.pdf","size":5}]}]
            b=root/"backup.json";b.write_text(json.dumps(data))
            with self.assertRaises(ValueError):prepare(b,root/"uploads",root/"import")
            self.assertFalse((root/"import").exists())
    def test_chunk_roundtrip(self):
        data={"a":"ä"*300000}
        self.assertEqual(json.loads("".join(store.encode_chunks(data))),data)
if __name__=="__main__":unittest.main()
