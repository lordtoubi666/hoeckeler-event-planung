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

# Access assertion fallback: use Cloudflare's rotating public keys, never email headers.
def _b64url(value):
    import base64
    if not re.fullmatch(r"[A-Za-z0-9_-]+",value):raise ValueError("invalid JWT base64")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

def access_config(env):
    issuer=str(getattr(env,"ACCESS_ISSUER","") or "").rstrip("/")
    aud=str(getattr(env,"ACCESS_AUD","") or "")
    host=str(getattr(env,"ACCESS_HOST","") or "")
    if not re.fullmatch(r"https://[a-z0-9-]+\.cloudflareaccess\.com",issuer) or not re.fullmatch(r"[0-9a-f]{64}",aud) or not re.fullmatch(r"[a-z0-9-]+\.[a-z0-9-]+\.workers\.dev",host):
        raise ValueError("invalid Access settings")
    return issuer,aud,host

def access_login_url(env):
    from urllib.parse import urlencode
    issuer,aud,host=access_config(env)
    return issuer+"/cdn-cgi/access/login/"+host+"?"+urlencode({"kid":aud,"redirect_url":"/?access_return=1"})

class AccessValidationError(ValueError):
    def __init__(self,reason):
        self.reason=reason
        super().__init__(reason)

def _claims(token,issuer,aud):
    try:
        if not isinstance(token,str) or len(token)>16384:raise ValueError()
        a,b,c=token.split(".")
        header=json.loads(_b64url(a)); claims=json.loads(_b64url(b))
        signature=_b64url(c)
    except Exception:raise AccessValidationError("jwt_format")
    if header.get("alg")!="RS256" or not isinstance(header.get("kid"),str):raise AccessValidationError("jwt_algorithm")
    now=time.time()
    audiences=claims.get("aud")
    if claims.get("iss")!=issuer:raise AccessValidationError("jwt_issuer")
    if not isinstance(audiences,list) or aud not in audiences:raise AccessValidationError("jwt_audience")
    if type(claims.get("exp")) not in (int,float) or not now<claims["exp"]:raise AccessValidationError("jwt_expired")
    if type(claims.get("iat")) not in (int,float) or not claims["iat"]<=now+60:raise AccessValidationError("jwt_issued_at")
    if "nbf" in claims and (type(claims["nbf"]) not in (int,float) or not claims["nbf"]<=now):raise AccessValidationError("jwt_not_before")
    if claims.get("type")!="app":raise AccessValidationError("jwt_type")
    if not isinstance(claims.get("email"),str) or not claims["email"].strip():raise AccessValidationError("jwt_email")
    return header,claims,(a+"."+b).encode("ascii"),signature

# Official Cloudflare team JWKS retrieved on 2026-12-20 over HTTPS.
# Short-lived outage fallback only. Normal requests fetch the live key set;
# never fall back when a live key set omits the presented kid.
_FALLBACK_JWKS_ISSUER="https://bitter-heart-2753.cloudflareaccess.com"
_FALLBACK_JWKS_UNTIL="2026-12-21T12:00:00+00:00"
_FALLBACK_JWKS=[
    {"kid":"883ed1f44f8c8d8abf0a86eda404d6a6d11848e4ee4b04087ac1a56c4fb86454","kty":"RSA","alg":"RS256","e":"AQAB","n":"vLcyziuB2xn0xTwrqAOPxVjL7pUgWW7lts0scI3633LN4GBLf-47gDait-eu6my-sgdIB7EfO7p4dLh7G_luVA-0W4eKtDqMLMUitEaV48izcuq4CYk4AnnnIgKvTaT0DnEUewbeU2rYaHzvrPWja2Zy_YImmHlhSaGGY4T-bhcfGZBLsgPNo3h9H98kG1yr7V3f1wi_2Le-j0EkrcERWhQn5XVoT0Ph45F4IdAncea4U5Wi4cPiIiN6ZwhxjGcI6XnJ51g7aIvk4Xkeo72My2XQpAXqa3_ZjpZIpoltqDp0rIEt-SXPNWDVpESCB8drJ0Wvum53aIjU0DXYhv4K2Q"},
    {"kid":"a547c2b4f9262364243123a0e4c01cf9b69668af2e4e07a83c3847142901d193","kty":"RSA","alg":"RS256","e":"AQAB","n":"qvhQGplS1tivU1oP0EmEPKMKLNzX3xTLhaijqHpHRMD_PF730ptN9ZBBe1u4rA-NdRK6BM_l5CPg-cffrbI3YMjEJzwgddrXknlHNZ-IT7O5cC4n-UDHrULeK_1CSKk72rGzDCIYt9rmtqHS4fgpcUwGdnFBuof5uaFyxp7mAZasxLf-Au1RCDi8SinK_3yyXNMPvGwUaqiCuwU_lTxdOQ1Oh7_ffF9QsSO5vHhRCH5GWWAbpaZ5cKsbIlRbqhkt09uYSDs2n5a6OnQm7GOQF1J226qpdXsd2vR8TFlAW2TOcVTh9VSRGq6Q3GAknIOp_ui01OFlLG9taJRnuX-Rxw"},
]
def _fallback_jwks(issuer):
    from datetime import datetime,timezone
    if issuer!=_FALLBACK_JWKS_ISSUER or datetime.now(timezone.utc)>=datetime.fromisoformat(_FALLBACK_JWKS_UNTIL):
        raise AccessValidationError("jwks_fetch")
    return {"keys":_FALLBACK_JWKS}

async def _live_jwks(issuer):
    from workers import fetch
    response=await fetch(issuer+"/cdn-cgi/access/certs",redirect="error",headers={"Accept":"application/json"})
    if not response.ok:raise AccessValidationError("jwks_http")
    jwks=await response.json()
    if not isinstance(jwks,dict) or not isinstance(jwks.get("keys"),list):
        raise AccessValidationError("jwks_format")
    return jwks

async def _verify_rs256(issuer,kid,message,signature):
    from js import crypto,Object,Uint8Array
    from pyodide.ffi import to_js
    def obj(value):return to_js(value,dict_converter=Object.fromEntries)
    try: jwks=await _live_jwks(issuer)
    except Exception:
        jwks=_fallback_jwks(issuer)
        print("Access verification: temporarily cached signing keys")
    candidates=[k for k in jwks.get("keys",[]) if k.get("kid")==kid and k.get("kty")=="RSA" and k.get("alg","RS256")=="RS256"]
    if len(candidates)!=1:raise AccessValidationError("jwks_key")
    try:
        jwk={k:candidates[0][k] for k in ("kty","n","e")}
        key=await crypto.subtle.importKey("jwk",obj(jwk),obj({"name":"RSASSA-PKCS1-v1_5","hash":"SHA-256"}),False,to_js(["verify"]))
    except Exception:raise AccessValidationError("crypto_import")
    try:
        return bool(await crypto.subtle.verify("RSASSA-PKCS1-v1_5",key,Uint8Array.new(to_js(list(signature))),Uint8Array.new(to_js(list(message)))))
    except Exception:raise AccessValidationError("crypto_verify")

async def verified_access_identity(ctx,env,headers=None):
    """Return verified email and a non-sensitive diagnostic status."""
    try:issuer,aud,_=access_config(env)
    except Exception:return None,"configuration_missing"
    try:
        access=getattr(ctx,"access",None)
        if access and str(access.aud)==aud:
            identity=await access.getIdentity()
            email=str(getattr(identity,"email","") or "").strip().casefold()
            if email:return email,"verified"
    except Exception:pass
    if headers is None:return None,"no_assertion"
    try:
        token=headers.get("Cf-Access-Jwt-Assertion") or ""
        if not token:
            from http.cookies import SimpleCookie
            cookies=SimpleCookie();cookies.load(headers.get("Cookie") or "")
            if "CF_Authorization" in cookies:token=cookies["CF_Authorization"].value
        if not token:return None,"no_assertion"
        header,claims,message,signature=_claims(token,issuer,aud)
        if not await _verify_rs256(issuer,header["kid"],message,signature):return None,"invalid_assertion:signature"
        return claims["email"].strip().casefold(),"verified"
    except AccessValidationError as failure:return None,"invalid_assertion:"+failure.reason
    except Exception:return None,"invalid_assertion:unexpected"

async def access_account(ctx,env,headers=None):
    email,status=await verified_access_identity(ctx,env,headers)
    if not email:return None,status
    try:
        mapping=json.loads(str(env.ACCESS_USERS))
        matches=[v for k,v in mapping.items() if k.strip().casefold()==email]
        if len(matches)==1 and isinstance(matches[0],str) and matches[0]:return matches[0],"verified"
        return None,"unmapped"
    except Exception:return None,"mapping_unavailable"

async def verified_access_user(ctx,env,headers=None):
    return (await access_account(ctx,env,headers))[0]
