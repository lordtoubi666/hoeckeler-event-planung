"""Request-local adapters. No mutable application state is kept in an isolate."""
from contextvars import ContextVar
from dataclasses import dataclass, field
from io import BytesIO
from urllib.parse import urlsplit
import json, re, time
from pathlib import PurePosixPath

current = ContextVar("request_state")
class Conflict(Exception): pass
class StorageError(Exception): pass

@dataclass
class Transaction:
    env: object
    data: dict
    secret: str
    dirty: bool = False
    deletes: list = field(default_factory=list)
    access_user_id: str | None = None
    access_mode: bool = False

def load_data(): return current.get().data
def save_data(value):
    tx=current.get()
    tx.data=value
    tx.dirty=True
def auth_secret(): return current.get().secret
def login_attempts():
    attempts=load_data().setdefault("_cf_login_attempts",{})
    now=time.time()
    for k in list(attempts):
        attempts[k]=[t for t in attempts[k] if now-t<900]
        if not attempts[k]:del attempts[k]
    return attempts

class RequestHandler:
    def __init__(self,path,headers,body,client):
        self.path=path
        self.headers=headers
        self.rfile=BytesIO(body)
        self.client_address=(client,0)
        self.wfile=BytesIO()
        self.status=500
        self.response_headers={}
    def send_response(self,status): self.status=status
    def send_header(self,key,value):
        if "\r" in str(value) or "\n" in str(value):raise ValueError("invalid response header")
        self.response_headers[key]=str(value)
    def end_headers(self): pass
    def do_GET(self): raise RuntimeError("Static routes are handled by the asset binding")

def key(event_id,filename):
    if not all(re.fullmatch(r"[A-Za-z0-9_.-]+",x or "") and x not in (".","..") for x in (event_id,filename)):
        raise ValueError("invalid document key")
    return f"uploads/{event_id}/{filename}"

def js_bytes(value):
    from pyodide.ffi import to_js
    return to_js(value)
async def await_file_read(event_id,filename):
    obj=await current.get().env.DOCUMENTS.get(key(event_id,filename))
    if not obj:return None
    buf=await obj.arrayBuffer()
    return buf.to_bytes() if hasattr(buf,"to_bytes") else bytes(buf)
async def await_file_write(event_id,filename,payload):
    await current.get().env.DOCUMENTS.put(key(event_id,filename),payload)
async def await_file_copy(old_event,old_name,new_event,new_name):
    payload=await await_file_read(old_event,old_name)
    if payload is None:raise StorageError("source document missing")
    await await_file_write(new_event,new_name,payload)
def defer_file_delete(event_id,filename):
    # Keep the old object until the D1 commit succeeds.
    current.get().deletes.append(key(event_id,filename))

async def _send_email(settings,to_addr,subject,body):
    # Generic SMTP sockets are not retained. Use an explicitly configured HTTPS
    # relay, or later enable the Cloudflare Email binding after approval.
    if not settings.get("email_enabled") or not to_addr:return False,"email disabled"
    env=current.get().env
    endpoint=getattr(env,"EMAIL_RELAY_URL",None)
    token=getattr(env,"EMAIL_RELAY_TOKEN",None)
    if not endpoint or not token:return False,"HTTPS email relay not configured"
    return await _post_json(str(endpoint),str(token),{"to":to_addr,"from":settings.get("smtp_from"),"subject":subject,"text":body})
async def _send_sms(settings,to_number,message):
    if not settings.get("sms_enabled") or not to_number:return False,"SMS disabled"
    env=current.get().env
    endpoint=str(settings.get("sms_webhook_url",""))
    # Allow only the explicitly approved relay, not an arbitrary URL in data.
    if not endpoint or endpoint!=getattr(env,"SMS_RELAY_URL",None):return False,"SMS relay not approved"
    return await _post_json(endpoint,str(getattr(env,"SMS_RELAY_TOKEN","") or ""),{"to":to_number,"message":message,"sender":settings.get("sms_sender","Hoeckeler")})
async def _post_json(endpoint,token,payload):
    if urlsplit(endpoint).scheme!="https":return False,"HTTPS relay required"
    try:
        from js import fetch,Object
        from pyodide.ffi import to_js
        headers={"Content-Type":"application/json"}
        if token:headers["Authorization"]="Bearer "+token
        opts=to_js({"method":"POST","headers":headers,"body":json.dumps(payload),"redirect":"error"},dict_converter=Object.fromEntries)
        response=await fetch(endpoint,opts)
        return (True,"") if response.ok else (False,f"relay HTTP {response.status}")
    except Exception:return False,"relay request failed"

async def verified_access_user(ctx, env):
    """Only trust the identity returned by the Workers Access runtime.
    An absent/invalid mapping or missing Access context fails closed."""
    try:
        access = getattr(ctx, "access", None)
        if not access:
            return None
        identity = await access.getIdentity()
        email = str(getattr(identity, "email", "") or "").strip().casefold()
        if not email:
            return None
        mapping = json.loads(str(env.ACCESS_USERS))
        matches = [v for k, v in mapping.items() if k.strip().casefold() == email]
        if len(matches) != 1 or not isinstance(matches[0], str) or not matches[0]:
            return None
        return matches[0]
    except Exception:
        return None
