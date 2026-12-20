"""Application-owned password verifiers and revocable sessions.

The browser performs PBKDF2-HMAC-SHA256 (600,000 rounds); the Worker stores
only a domain-separated HMAC of the derived password-equivalent, using the
installation secret. The derived value must be treated as a password and is
never returned, persisted or logged. TLS is mandatory.
"""
import hashlib,hmac,re,secrets,time
from http.cookies import SimpleCookie
from runtime import auth_secret,save_data

SCHEME="browser-pbkdf2-sha256-600k-hmac-v1"
ITERATIONS=600000
COOKIE="__Host-hes_session"
TTL=12*3600
HEX32=re.compile(r"[0-9a-f]{32}")
HEX64=re.compile(r"[0-9a-f]{64}")

def _mac(label,value):
    return hmac.new(auth_secret().encode(),label+b"\0"+value,hashlib.sha256).hexdigest()

def credential_fields(cred):
    if not isinstance(cred,dict):raise ValueError("Password credential required")
    salt,proof=cred.get("salt"),cred.get("proof")
    if not isinstance(salt,str) or not HEX32.fullmatch(salt) or not isinstance(proof,str) or not HEX64.fullmatch(proof):
        raise ValueError("Invalid password credential")
    return {"salt":salt,"password_hash":_mac(b"app-password-v1",bytes.fromhex(salt)+bytes.fromhex(proof)),"password_scheme":SCHEME,"password_iterations":ITERATIONS}

def parameters(data,username):
    user=next((u for u in data["users"] if u.get("username","").casefold()==username and u.get("active",True)),None)
    if user and user.get("password_scheme")==SCHEME:
        return {"scheme":SCHEME,"salt":user["salt"],"iterations":ITERATIONS}
    if user and not user.get("password_scheme"):
        return {"scheme":"legacy","salt":_mac(b"dummy-password-salt",username.encode())[:32],"iterations":ITERATIONS}
    return {"scheme":SCHEME,"salt":_mac(b"dummy-password-salt",username.encode())[:32],"iterations":ITERATIONS}

def verify(user,proof):
    if user.get("password_scheme")!=SCHEME or not isinstance(proof,str) or not HEX64.fullmatch(proof):return False
    try:
        expected=credential_fields({"salt":user["salt"],"proof":proof})["password_hash"]
        return hmac.compare_digest(expected,user["password_hash"])
    except (ValueError,KeyError,TypeError):return False

def cookie_token(headers):
    try:
        c=SimpleCookie();c.load(headers.get("Cookie",""));m=c.get(COOKIE)
        return m.value if m and HEX64.fullmatch(m.value) else None
    except Exception:return None

def _session_hash(token): return _mac(b"app-session-v1",token.encode())
def prune(data):
    now=time.time()
    sessions=data.setdefault("_app_sessions",{})
    for k,v in list(sessions.items()):
        if not isinstance(v,dict) or v.get("exp",0)<=now:sessions.pop(k,None)
    return sessions

def issue(data,user):
    sessions=prune(data)
    uid=user["id"]
    own=sorted(((k,v) for k,v in sessions.items() if v.get("uid")==uid),key=lambda kv:kv[1]["exp"])
    for k,_ in own[:-4]:sessions.pop(k,None)
    token=secrets.token_hex(32)
    sessions[_session_hash(token)]={"uid":uid,"exp":int(time.time())+TTL}
    save_data(data)
    return f"{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={TTL}"

def session_user(data,headers):
    token=cookie_token(headers)
    if not token:return None
    rec=data.get("_app_sessions",{}).get(_session_hash(token))
    if not rec or rec.get("exp",0)<=time.time():return None
    return next((u for u in data["users"] if u["id"]==rec["uid"] and u.get("active",True)),None)

def revoke(data,uid=None,headers=None):
    sessions=data.setdefault("_app_sessions",{})
    if uid is not None:
        for k,v in list(sessions.items()):
            if v.get("uid")==uid:sessions.pop(k,None)
    elif headers is not None:
        token=cookie_token(headers)
        if token:sessions.pop(_session_hash(token),None)
    save_data(data)

def clear_cookie():return f"{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"

def throttle(data,kind,username,client,limit=5,window=900):
    # All attempts are charged before verification, including nonexistent users.
    now=time.time()
    table=data.setdefault("_app_throttle",{})
    for k,v in list(table.items()):
        fresh=[t for t in v if now-t<window]
        if fresh:table[k]=fresh
        else:table.pop(k,None)
    keys=[kind+":u:"+_mac(b"throttle-user",username.encode()),kind+":ip:"+_mac(b"throttle-ip",client.encode())]
    if len(table)>5000:return False
    if len(table.get(keys[0],[]))>=limit or len(table.get(keys[1],[]))>=max(20,limit):return False
    for k in keys:table.setdefault(k,[]).append(now)
    save_data(data)
    return True

def backup_data(data):
    return {k:v for k,v in data.items() if k not in ("_app_sessions","_app_throttle","_cf_login_attempts")}

def invalidate_restore(data):
    for k in ("_app_sessions","_app_throttle","_cf_login_attempts"):data.pop(k,None)
    return data
