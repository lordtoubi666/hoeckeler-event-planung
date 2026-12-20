"""Patch generated v55 domain logic; fail on changed source anchors."""
def patch_domain(s):
    def sub(a,b):
        nonlocal s
        if s.count(a)!=1:raise RuntimeError("authentication patch mismatch: "+a[:100])
        s=s.replace(a,b,1)
    s="import app_auth\n"+s
    start=s.index("        c = SimpleCookie()",s.index("    def _current_user"))
    end=s.index("\n    def _public_user",start)
    s=s[:start]+"        return app_auth.session_user(data,self.headers)\n"+s[end:]
    start=s.index("        if p.path == '/api/login':",s.index("    async def do_POST"))
    end=s.index("        if p.path == '/api/request-password-reset':",start)
    s=s[:start]+'''        if p.path == '/api/auth/parameters':
            username=str(body.get('username','')).strip().casefold()[:128]
            return self._json(200,app_auth.parameters(data,username))
        if p.path == '/api/login':
            username=str(body.get('username','')).strip().casefold()[:128]
            client=self.client_address[0] if self.client_address else 'unknown'
            if not app_auth.throttle(data,'login',username,client):
                return self._json(429,{'error':'Zu viele Anmeldeversuche. Bitte später erneut versuchen.'})
            user=next((u for u in data['users'] if u.get('username','').casefold()==username and u.get('active',True)),None)
            valid=False
            if user and user.get('password_scheme')==app_auth.SCHEME:
                valid=app_auth.verify(user,body.get('proof'))
            elif user and not user.get('password_scheme'):
                # Preserve legacy hashes; migrate only after valid legacy authentication.
                password=body.get('password')
                if isinstance(password,str) and len(password)<=1024 and body.get('credential'):
                    valid=_verify_password(password,user)
                    if valid:
                        try:user.update(app_auth.credential_fields(body['credential']))
                        except ValueError:return self._json(400,{'error':'Ungültige Zugangsdaten'})
            if not valid:return self._json(401,{'error':'Benutzername oder Passwort ungültig.'})
            self._audit(data,user,'login','user',user['id'])
            return self._json(200,{'user':self._public_user(user)},{'Set-Cookie':app_auth.issue(data,user)})
        if p.path == '/api/logout':
            app_auth.revoke(data,headers=self.headers)
            return self._json(200,{'ok':True},{'Set-Cookie':app_auth.clear_cookie()})
'''+s[end:]
    sub("        if roles and u.get('role') not in roles:", """        if u.get('must_change_password') and urlparse(self.path).path!='/api/change-password':
            self._json(403,{'error':'password change required','code':'password_change_required'})
            return None
        if roles and u.get('role') not in roles:""")
    # Reset issuance and completion are throttled; disable delivery until configured.
    sub("            user = next((x for x in data.get('users', []) if x.get('username', '').lower() == username and x.get('active', True)), None)\n            if user:", """            if not app_auth.throttle(data,'reset_request',username,self.client_address[0],limit=3):
                return self._json(429,{'error':'Bitte später erneut versuchen.'})
            user = next((x for x in data.get('users', []) if x.get('username', '').lower() == username and x.get('active', True)), None)
            if user and (data.get('settings',{}).get('email_enabled') or data.get('settings',{}).get('sms_enabled')):""")
    sub("            new_password = str(body.get('new_password', ''))\n            if len(new_password) < 10:\n                return self._json(400, {'error': 'new password must contain at least 10 characters'})\n            user =", """            if not app_auth.throttle(data,'reset_verify',username,self.client_address[0]):
                return self._json(429,{'error':'Bitte später erneut versuchen.'})
            try: credential=app_auth.credential_fields(body.get('credential'))
            except ValueError:return self._json(400,{'error':'Ungültige Zugangsdaten'})
            user =""")
    sub("            salt = secrets.token_hex(16)\n            user['salt'] = salt\n            user['password_hash'] = _hash_password(new_password, salt)\n            user['password_iterations'] = PASSWORD_ITERATIONS", """            user.update(credential)
            app_auth.revoke(data,user['id'])""")
    sub("'must_change_password': bool(body.get('must_change_password', False))","'must_change_password': True")
    # Invite and direct create: accept only hardened credential (no raw new password).
    sub("            password = str(body.get('password', ''))\n            display_name", "            display_name")
    sub("            if not username or not password:\n                return self._json(400, {'error': 'username and password required'})\n            if len(password) < 10:\n                return self._json(400, {'error': 'password must contain at least 10 characters'})", """            if not username or len(username)>128:return self._json(400,{'error':'Benutzername erforderlich'})
            try:credential=app_auth.credential_fields(body.get('credential'))
            except ValueError:return self._json(400,{'error':'Ungültige Zugangsdaten'})""")
    sub("            password = str(body.get('password', '')).strip()\n            role", "            role")
    sub("            if not username or not password:\n                return self._json(400, {'error': 'username and password required'})", """            if not username or len(username)>128:return self._json(400,{'error':'Benutzername erforderlich'})
            try:credential=app_auth.credential_fields(body.get('credential'))
            except ValueError:return self._json(400,{'error':'Ungültige Zugangsdaten'})""")
    assert s.count("'salt': salt, 'password_hash': _hash_password(password, salt), 'password_iterations': PASSWORD_ITERATIONS")==2
    s=s.replace("'salt': salt, 'password_hash': _hash_password(password, salt), 'password_iterations': PASSWORD_ITERATIONS","**credential")
    sub("            login_token = _sign({'uid': item['id'], 'exp': int(time.time() + 12 * 3600)})\n            secure = '; Secure' if COOKIE_SECURE else ''\n            return self._json(200, {'user': self._public_user(item)}, {'Set-Cookie': f'hes_session={login_token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=43200{secure}'})","            return self._json(200,{'user':self._public_user(item)},{'Set-Cookie':app_auth.issue(data,item)})")
    start=s.index("            current = str(body.get('current_password'",s.index("        if p.path == '/api/change-password':"))
    end=s.index("        if p.path == '/api/test-sms':",start)
    s=s[:start]+'''            if not app_auth.throttle(data,'change_password',u['username'].casefold(),self.client_address[0]):
                return self._json(429,{'error':'Bitte später erneut versuchen.'})
            if not app_auth.verify(u,body.get('current_proof')):
                return self._json(403,{'error':'Aktuelles Passwort ungültig'})
            try:credential=app_auth.credential_fields(body.get('credential'))
            except ValueError:return self._json(400,{'error':'Ungültige Zugangsdaten'})
            u.update(credential)
            u['must_change_password']=False
            app_auth.revoke(data,u['id'])
            self._audit(data,u,'password_changed','user',u['id'])
            return self._json(200,{'ok':True},{'Set-Cookie':app_auth.issue(data,u)})
'''+s[end:]
    sub("            if body.get('password'):\n                salt = secrets.token_hex(16)\n                item['salt'] = salt\n                item['password_hash'] = _hash_password(str(body['password']), salt)\n                item['password_iterations'] = PASSWORD_ITERATIONS\n                item['must_change_password'] = False","""            if body.get('credential'):
                try:item.update(app_auth.credential_fields(body['credential']))
                except ValueError:return self._json(400,{'error':'Ungültige Zugangsdaten'})
                item['must_change_password']=True
                app_auth.revoke(data,item['id'])
            if not item.get('active',True) or 'role' in body:app_auth.revoke(data,item['id'])
            self._audit(data,u,'user_updated','user',item['id'])""")
    sub("            for k in ('display_name', 'role', 'person_id', 'active', 'must_change_password', 'email_notifications', 'sms_notifications'):", """            if 'role' in body and body['role'] not in ('admin','manager','employee'):
                return self._json(400,{'error':'invalid role'})
            if item['id']==u['id'] and (body.get('active') is False or body.get('role',u['role'])!='admin'):
                return self._json(400,{'error':'cannot remove own admin access'})
            for k in ('display_name', 'role', 'person_id', 'active', 'must_change_password', 'email_notifications', 'sms_notifications'):""")
    sub("                affected.append(uid_)","                app_auth.revoke(data,uid_)\n                affected.append(uid_)")
    sub("        elif kind == 'users' and u['role'] == 'admin':\n            data['users'] = [x for x in data['users'] if x['id'] != item_id]", """        elif kind == 'users' and u['role'] == 'admin':
            if item_id==u['id']:return self._json(400,{'error':'cannot delete own account'})
            app_auth.revoke(data,item_id)
            data['users'] = [x for x in data['users'] if x['id'] != item_id]""")
    sub("            payload = json.dumps(data, indent=2, ensure_ascii=False).encode()", "            payload = json.dumps(app_auth.backup_data(data), indent=2, ensure_ascii=False).encode()")
    sub("            save_data(_ensure_keys(body))","            save_data(_ensure_keys(app_auth.invalidate_restore(body)))")
    return s
