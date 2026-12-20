import asyncio, base64, hashlib, json, sqlite3, sys, tempfile, types, unittest, zipfile
from pathlib import Path
from io import BytesIO
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/"src")]
from build import build
build()
import domain,runtime,store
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
    async def req(self,method,path,body=None,role="admin"):
        if role:
            user="usr_a" if role=="admin" else "usr_b"
            cookie="hes_session="+domain._sign({"uid":user,"exp":9999999999})
        else:cookie=""
        b=json.dumps(body or {}).encode()
        h=domain.Handler(path,{"Cookie":cookie,"Content-Length":str(len(b)),"Host":"staging.example","X-Forwarded-Proto":"https"},b,"test")
        await getattr(h,"do_"+method)()
        return h
    async def test_login_legacy_hash(self):
        h=await self.req("POST","/api/login",{"username":"admin","password":"Test-password-very-long"},None)
        self.assertEqual(h.status,200);self.assertIn("Secure",h.response_headers["Set-Cookie"])
        for _ in range(5):
            h=await self.req("POST","/api/login",{"username":"admin","password":"no"},None)
            self.assertEqual(h.status,401)
        self.assertEqual((await self.req("POST","/api/login",{"username":"admin","password":"no"},None)).status,429)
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
    async def test_verified_access_mapping_and_roles(self):
        class Access:
            aud="a"*64
            async def getIdentity(self): return types.SimpleNamespace(email="ADMIN@example.test")
        env=types.SimpleNamespace(ACCESS_USERS='{"admin@example.test":"usr_a"}',ACCESS_ISSUER="https://test.cloudflareaccess.com",ACCESS_AUD="a"*64,ACCESS_HOST="test.test.workers.dev")
        self.assertEqual(await runtime.verified_access_user(types.SimpleNamespace(access=Access()),env),"usr_a")
        self.assertIsNone(await runtime.verified_access_user(types.SimpleNamespace(),env))
        self.assertIsNone(await runtime.verified_access_user(types.SimpleNamespace(access=Access()),types.SimpleNamespace(**{**vars(env),"ACCESS_USERS":'{}'})))
        self.tx.access_mode=True
        self.tx.access_user_id="usr_b"
        self.assertEqual((await self.req("POST","/api/events",{"name":"Denied"},"admin")).status,403)
        self.assertEqual(json.loads((await self.req("GET","/api/me",role="admin")).wfile.getvalue())["user"]["id"],"usr_b")
        self.tx.access_user_id="usr_a"
        self.assertEqual((await self.req("POST","/api/login",{"username":"admin","password":"anything"})).status,403)
        self.assertEqual((await self.req("GET","/api/me",role=None)).status,200)
        self.data["users"][0]["active"]=False
        self.assertEqual((await self.req("GET","/api/me",role="admin")).status,401)
        self.tx.access_user_id=None
        self.assertEqual((await self.req("GET","/api/me",role="admin")).status,401)
    async def test_access_assertion_validation(self):
        import time
        from unittest.mock import AsyncMock, patch
        issuer="https://test.cloudflareaccess.com"; aud="a"*64
        env=types.SimpleNamespace(ACCESS_ISSUER=issuer,ACCESS_AUD=aud,ACCESS_HOST="test.test.workers.dev",ACCESS_USERS='{"admin@example.test":"usr_a"}')
        def encoded(x):return base64.urlsafe_b64encode(json.dumps(x).encode()).decode().rstrip("=")
        claims={"iss":issuer,"aud":[aud],"type":"app","iat":int(time.time())-10,"exp":int(time.time())+600,"email":"admin@example.test"}
        def token(extra=None,header=None):
            return encoded(header or {"alg":"RS256","kid":"test"})+"."+encoded({**claims,**(extra or {})})+".c2ln"
        ctx=types.SimpleNamespace()
        with patch.object(runtime,"_verify_rs256",new=AsyncMock(return_value=True)) as verify:
            self.assertEqual(await runtime.access_account(ctx,env,{"Cf-Access-Jwt-Assertion":token()}),("usr_a","verified"))
            self.assertEqual(await runtime.access_account(ctx,env,{"Cookie":"CF_Authorization="+token()}),("usr_a","verified"))
            for extra in ({"aud":["b"*64]},{"iss":"https://wrong.cloudflareaccess.com"},{"exp":0},{"type":"identity"},{"email":""},{"iat":int(time.time())+3600}):
                self.assertTrue((await runtime.access_account(ctx,env,{"Cf-Access-Jwt-Assertion":token(extra)}))[1].startswith("invalid_assertion:"))
            self.assertEqual(await runtime.access_account(ctx,env,{"Cf-Access-Jwt-Assertion":token(header={"alg":"none","kid":"test"})}),(None,"invalid_assertion:jwt_algorithm"))
            self.assertEqual(await runtime.access_account(ctx,env,{"Cf-Access-Authenticated-User-Email":"admin@example.test"}),(None,"no_assertion"))
            self.assertEqual(await runtime.access_account(ctx,env,{"Cf-Access-Jwt-Assertion":token({"email":"outsider@example.test"})}),(None,"unmapped"))
            verify.return_value=False
            self.assertEqual(await runtime.access_account(ctx,env,{"Cf-Access-Jwt-Assertion":token()}),(None,"invalid_assertion:signature"))
        self.assertTrue(runtime.access_login_url(env).startswith(issuer+"/cdn-cgi/access/login/test.test.workers.dev?"))
    async def test_access_fails_closed_when_rotating_keys_unavailable(self):
        import time
        from unittest.mock import AsyncMock, patch
        issuer="https://test.cloudflareaccess.com"; aud="a"*64
        env=types.SimpleNamespace(ACCESS_ISSUER=issuer,ACCESS_AUD=aud,ACCESS_HOST="test.test.workers.dev",ACCESS_USERS='{"admin@example.test":"usr_a"}')
        def encoded(x):return base64.urlsafe_b64encode(json.dumps(x).encode()).decode().rstrip("=")
        token=encoded({"alg":"RS256","kid":"rotating"})+"."+encoded({"iss":issuer,"aud":[aud],"type":"app","iat":int(time.time())-10,"exp":int(time.time())+600,"email":"admin@example.test"})+".c2ln"
        with patch.object(runtime,"_verify_rs256",new=AsyncMock(side_effect=runtime.AccessValidationError("jwks_network"))):
            self.assertEqual(await runtime.access_account(types.SimpleNamespace(),env,{"Cf-Access-Jwt-Assertion":token}),(None,"invalid_assertion:jwks_network"))
        self.assertFalse(hasattr(runtime,"_FALLBACK_JWKS"))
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
