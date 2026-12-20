// The derived value is a password-equivalent; keep it in memory for the single
// HTTPS request only. The Worker stores a keyed HMAC, never this value.
const authHex=bytes=>Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
const authUnhex=hex=>Uint8Array.from(hex.match(/../g),v=>parseInt(v,16));
async function authDerive(password,salt){
  if(!window.isSecureContext||!crypto.subtle)throw new Error('Sichere HTTPS-Verbindung erforderlich.');
  if(typeof password!=='string'||password.length>1024)throw new Error('Ungültiges Passwort.');
  const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(password),'PBKDF2',false,['deriveBits']);
  return authHex(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:authUnhex(salt),iterations:600000},key,256));
}
async function authCredential(password,legacy=false){
  if(!legacy&&password.length<12)throw new Error('Das Passwort muss mindestens 12 Zeichen haben.');
  const salt=authHex(crypto.getRandomValues(new Uint8Array(16)));
  return {salt,proof:await authDerive(password,salt)};
}
async function authParameters(username){
  const r=await fetch('/api/auth/parameters',{method:'POST',headers:{'Content-Type':'application/json'},credentials:'same-origin',body:JSON.stringify({username})});
  if(!r.ok)throw new Error('Anmeldung derzeit nicht verfügbar.');
  return r.json();
}
async function authRequest(url,opts){
  if(typeof opts.body!=='string')return opts;
  const login=url==='/api/login',change=url==='/api/change-password',reset=url==='/api/complete-password-reset';
  const create=url==='/api/users'||url==='/api/accept-invite'||(/^\/api\/users\/[^/]+$/.test(url)&&opts.method==='PATCH');
  if(!login&&!change&&!reset&&!create)return opts;
  const b=JSON.parse(opts.body);
  if(login){
    const p=await authParameters(b.username);
    if(p.scheme==='legacy'){b.credential=await authCredential(b.password,true)}
    else {b.proof=await authDerive(b.password,p.salt);delete b.password}
  }else if(change){
    const p=await authParameters(state.current_user.username);
    b.current_proof=await authDerive(b.current_password,p.salt);
    b.credential=await authCredential(b.new_password);delete b.current_password;delete b.new_password;delete b.confirm_password;
  }else if(reset){
    b.credential=await authCredential(b.new_password);delete b.new_password;
  }else if(b.password){
    b.credential=await authCredential(b.password);delete b.password;
  }
  return {...opts,body:JSON.stringify(b)};
}
