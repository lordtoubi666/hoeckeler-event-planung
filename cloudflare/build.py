"""Build the Worker-compatible domain module from the checked-in v55 release."""
from pathlib import Path
import ast, zipfile
ROOT=Path(__file__).resolve().parent
ARCHIVE=ROOT.parent/"event_shift_planner_v55.zip"
def replace_once(s,a,b):
    if s.count(a)!=1: raise RuntimeError(f"Expected one occurrence: {a[:100]}")
    return s.replace(a,b,1)
def build():
    with zipfile.ZipFile(ARCHIVE) as z:
        source=z.read("server.py").decode()
        for name in z.namelist():
            if name.startswith("static/") and not name.endswith("/") and len(Path(name).parts)==2:
                (ROOT/"public").mkdir(exist_ok=True)
                (ROOT/"public"/Path(name).name).write_bytes(z.read(name))
    # Replace all physical file operations before adapting async calls.
    source=replace_once(source,'fp=UPLOADS/event_id/doc.get("stored_name","")\n            if not fp.exists():return self._json(404,{"error":"file missing"})\n            payload=fp.read_bytes();','payload=await_file_read(event_id,doc.get("stored_name",""))\n            if payload is None:return self._json(404,{"error":"file missing"})\n            ')
    source=replace_once(source,'                import shutil\n','')
    source=replace_once(source,'oldfp=UPLOADS/source_id/olddoc.get("stored_name","")\n                    if oldfp.exists():\n                        newname=nd["id"]+Path(olddoc.get("stored_name","")).suffix;nd["stored_name"]=newname;(UPLOADS/ev["id"]).mkdir(parents=True,exist_ok=True);shutil.copy2(oldfp,UPLOADS/ev["id"]/newname);ev["documents"].append(nd)','newname=nd["id"]+Path(olddoc.get("stored_name","")).suffix;nd["stored_name"]=newname\n                    await_file_copy(source_id,olddoc.get("stored_name",""),ev["id"],newname)\n                    ev["documents"].append(nd)')
    source=replace_once(source,'folder=UPLOADS/event_id;folder.mkdir(parents=True,exist_ok=True);(folder/stored).write_bytes(payload)','await_file_write(event_id,stored,payload)')
    source=replace_once(source,'fp=UPLOADS/ev["id"]/doc.get("stored_name","")\n                    if fp.exists():fp.unlink()','defer_file_delete(ev["id"],doc.get("stored_name",""))')
    source=replace_once(source,'{"ok":True,"storage":"postgresql" if DATABASE_URL else "json-development"}','{"ok":True,"storage":"cloudflare-d1"}')
    source=source.replace('AUTH_SECRET.encode()','auth_secret().encode()')
    source=source.replace('LOGIN_ATTEMPTS.get(key,[])','login_attempts().get(key,[])').replace('LOGIN_ATTEMPTS[key]','login_attempts()[key]').replace('LOGIN_ATTEMPTS.pop(key,None)','login_attempts().pop(key,None)')
    # Keep throttling across isolates by persisting failures and successful clears.
    source=source.replace('login_attempts()[key]=attempts+[now];return','login_attempts()[key]=attempts+[now];save_data(data);return').replace('login_attempts().pop(key,None);token=','login_attempts().pop(key,None);save_data(data);token=')
    source=replace_once(source,'state["current_user"]=self._public_user(u)','''state["current_user"]=self._public_user(u)
            state["settings"]={k:v for k,v in data["settings"].items() if k not in ("smtp_password","sms_bearer_token")}
            state["notifications"]=[n for n in state["notifications"] if n.get("user_id")==u["id"]]
            state["password_resets"]= []
            state["email_queue"]= []
            state["sms_queue"]= []
            state["audit_log"]= []''')
    # Keep employee names for swap/shift leader labels, but hide other contact details and private documents.
    source=replace_once(source,'if u["role"]=="employee" and u.get("person_id"):\n                pid=u["person_id"]','''if u["role"]=="employee":
                pid=u.get("person_id","")
                published={e["id"] for e in data["events"] if e.get("status")=="published" and not e.get("archived")}
                state["events"]=[{**e,"documents":[d for d in e.get("documents",[]) if d.get("employee_visible")]} for e in data["events"] if e["id"] in published]
                state["shifts"]=[sh for sh in data["shifts"] if sh.get("event_id") in published]
                state["people"]=[p if p.get("id")==pid else {"id":p.get("id"),"name":p.get("name"),"active":p.get("active",True)} for p in data["people"]]
                state["settings"]={k:v for k,v in state["settings"].items() if k in ("min_rest_hours","weekly_warning_hours")}
                state["templates"]=[]''')
    source=replace_once(source,'if u.get("role")=="employee" and not doc.get("employee_visible",False):','if u.get("role")=="employee" and (not doc.get("employee_visible",False) or ev.get("status")!="published" or ev.get("archived")):')
    source=replace_once(source,'if not data["users"]:\n        salt=secrets.token_hex(16)','if not data["users"]:\n        raise ValueError("No existing administrator: initialize D1 using the migration tool")\n        salt=secrets.token_hex(16)')
    # Use only the verified request-local Access identity when running on staging.
    source=replace_once(source,'        data=data or load_data(); c=SimpleCookie()',"""        data=data or load_data()
        tx=access_context.get()
        if tx.access_mode:
            return next((u for u in data["users"] if u.get("id")==tx.access_user_id and u.get("active",True)),None)
        c=SimpleCookie()""")
    source=replace_once(source,'        if p.path=="/api/login":',"""        if access_context.get().access_mode and p.path in ("/api/login","/api/logout","/api/request-password-reset","/api/complete-password-reset","/api/change-password","/api/accept-invite"):
            return self._json(403,{"error":"Anmeldung und Passwortverwaltung erfolgen über Cloudflare Access."})
        if p.path=="/api/login":""")
    # Remove OS-specific infrastructure; domain logic and exports are otherwise unchanged.
    tree=ast.parse(source)
    keep_imports={"urllib.parse","http.cookies","io","xml.sax.saxutils","pathlib"}
    skip={"_pg_load","_pg_save","load_data","save_data","_reminder_worker","_send_email","_send_sms"}
    result=[]
    for n in tree.body:
        if isinstance(n,ast.ImportFrom):
            if n.module in keep_imports:result.append(n)
        elif isinstance(n,ast.Import):continue
        elif isinstance(n,ast.FunctionDef):
            if n.name=="_ensure_keys":
                for part in ast.walk(n):
                    if isinstance(part,ast.If) and isinstance(part.test,ast.UnaryOp) and part.body and isinstance(part.body[0],ast.Raise):part.body=part.body[:1]
            if n.name not in skip:result.append(n)
        elif isinstance(n,ast.Assign):
            if isinstance(n.targets[0],ast.Name) and n.targets[0].id in {"EMPTY","PASSWORD_ITERATIONS","ALLOWED_EVENT_FILE_TYPES"}:result.append(n)
        elif isinstance(n,ast.ClassDef) and n.name=="Handler":
            n.bases=[ast.Name(id="RequestHandler",ctx=ast.Load())]
            n.body=[m for m in n.body if not isinstance(m,ast.FunctionDef) or m.name not in {"translate_path","end_headers"}]
            result.append(n)
    prefix=ast.parse('''import json, uuid, zipfile, hashlib, hmac, base64, time, secrets
from runtime import current as access_context, RequestHandler, load_data, save_data, auth_secret, login_attempts, _send_email, _send_sms, await_file_read, await_file_write, await_file_copy, defer_file_delete
COOKIE_SECURE=True
MAX_EVENT_FILE_BYTES=20*1024*1024
''').body
    # Await functions that perform external IO and propagate async to their callers.
    async_names={"_send_email","_send_sms","await_file_read","await_file_write","await_file_copy","_notify_user","_notify","_process_automatic_reminders","do_GET","do_POST","do_PATCH","do_DELETE"}
    class Convert(ast.NodeTransformer):
        def visit_FunctionDef(self,n):
            self.generic_visit(n)
            if n.name in async_names:
                return ast.copy_location(ast.AsyncFunctionDef(name=n.name,args=n.args,body=n.body,decorator_list=n.decorator_list,returns=n.returns,type_comment=n.type_comment),n)
            return n
        def visit_Call(self,n):
            self.generic_visit(n)
            name=n.func.id if isinstance(n.func,ast.Name) else n.func.attr if isinstance(n.func,ast.Attribute) else ""
            if name in async_names:return ast.copy_location(ast.Await(value=n),n)
            return n
    # The HTTP static fallback is intercepted by entry.py. No HTTP server exists.
    out=ast.Module(body=prefix+result,type_ignores=[])
    out=Convert().visit(out)
    ast.fix_missing_locations(out)
    content=ast.unparse(out)+"\n"
    from patch_app_auth import patch_domain
    content=patch_domain(content)
    compile(content,"domain.py","exec")
    (ROOT/"src/domain.py").write_text(content)
    # The original local bootstrap account is deliberately disabled on Workers.
    index=ROOT/"public/index.html"
    html=index.read_text()
    html=replace_once(html,'<div class="login-hint">Erststart: admin / ChangeMe123! &nbsp;–&nbsp; Passwort danach ändern.</div>','<div class="login-hint">Staging – nur Testdaten.</div>')
    html=replace_once(html,"v44 Employee Experience","v55 · Cloudflare Staging")
    html=html.replace('minlength="10"','minlength="12"')
    html=html.replace("v55 · Cloudflare Staging","v55 · App-Login Staging")
    html=html.replace("Reset-Code an die hinterlegte E-Mail-Adresse und/oder Mobilnummer senden.","Falls kein Reset-Code ankommt, wende dich an den Administrator. E-Mail-/SMS-Versand ist nur mit konfiguriertem Versanddienst verfügbar.")
    gate='<div id="passwordGate" class="login-overlay hidden"><form id="passwordGateForm" class="login-card"><h1>Passwort ändern</h1><p>Bitte setze zuerst dein persönliches Passwort.</p><label>Aktuelles Passwort<input name="current_password" type="password" autocomplete="current-password" required></label><label>Neues Passwort<input name="new_password" type="password" minlength="12" autocomplete="new-password" required></label><label>Passwort bestätigen<input name="confirm_password" type="password" minlength="12" autocomplete="new-password" required></label><button class="primary">Passwort speichern</button><button type="button" id="passwordGateLogout" class="secondary">Abmelden</button><div id="passwordGateError" class="form-error"></div></form></div>'
    html=replace_once(html,'<div id="inviteOverlay"',gate+'\n<div id="inviteOverlay"')
    index.write_text(html)
    app=ROOT/"public/app.js"
    js=app.read_text()
    js=replace_once(js,"const api=async(url,opts={})=>{","const api=async(url,opts={})=>{\n  opts=await authRequest(url,opts);")
    js=replace_once(js,"state.current_user=null;appliedDefaultView=false;showLogin()","state.current_user=null;window.location.replace('/')")
    js=replace_once(js,"}catch(e){if(e.status===401){appliedDefaultView=false;return showLogin()}throw e}","}catch(e){if(e.status===401){appliedDefaultView=false;return showLogin()}if(e.payload?.code==='password_change_required'){const r=await api('/api/me');state.current_user=r.user;hideLogin();$('#passwordGate').classList.remove('hidden');return}throw e}")
    js += """
if($('#passwordGateForm'))$('#passwordGateForm').onsubmit=async e=>{
  e.preventDefault();const b=formJSON(e.target);
  if(b.new_password!==b.confirm_password){$('#passwordGateError').textContent='Die Passwörter stimmen nicht überein.';return}
  try{await api('/api/change-password',{method:'POST',body:JSON.stringify(b)});e.target.reset();$('#passwordGate').classList.add('hidden');await load()}catch(err){$('#passwordGateError').textContent=err.message}
};
if($('#passwordGateLogout'))$('#passwordGateLogout').onclick=async()=>{await api('/api/logout',{method:'POST',body:'{}'});window.location.replace('/')};
"""
    app.write_text((ROOT/"auth_client.js").read_text()+"\n"+js)
    # Do not cache personal calendar links, invitations, or API requests.
    sw=ROOT/"public/service-worker.js"
    sw.write_text("""const CACHE='hoeckeler-cloudflare-v55-app-auth-1';
const SHELL=['/index.html','/style.css','/app.js','/manifest.json','/hoeckeler-logo.png'];
self.addEventListener('install',e=>e.waitUntil(caches.open(CACHE).then(c=>c.addAll(SHELL)).then(()=>self.skipWaiting())));
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',e=>{
  const u=new URL(e.request.url);
  if(e.request.method!=='GET'||u.origin!==self.location.origin||u.search)return;
  if(e.request.mode==='navigate'&&(u.pathname==='/'||u.pathname==='/index.html')){
    e.respondWith(fetch(e.request).catch(()=>caches.match('/index.html')));return;
  }
  if(SHELL.includes(u.pathname))e.respondWith(fetch(e.request).catch(()=>caches.match(u.pathname)));
});
""")
    # Keep the Worker directly invoked by Access: the Static Assets router
    # does not propagate ctx.access. Bundle the unchanged public shell.
    import mimetypes
    asset_types={"manifest.json":"application/manifest+json","app.js":"application/javascript","service-worker.js":"application/javascript"}
    assets={}
    for file in sorted((ROOT/"public").iterdir()):
        if file.is_file():
            mime=asset_types.get(file.name) or mimetypes.guess_type(file.name)[0] or "application/octet-stream"
            if mime.startswith("text/") or mime=="application/javascript":mime+="; charset=utf-8"
            assets["/"+file.name]=(mime,file.read_bytes())
    (ROOT/"src/bundled_assets.py").write_text("ASSETS = "+repr(assets)+"\n")
if __name__=="__main__":build()
