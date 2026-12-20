"""Create a synthetic, non-overwriting D1 seed locally (never commit output).

Set AUTH_SECRET in a private shell from the NEW staging Worker secret.
Answer the password prompt privately. Do not use a real account or password.
"""
import argparse,getpass,hashlib,hmac,json,os,secrets,sys
from pathlib import Path
def main():
    p=argparse.ArgumentParser();p.add_argument("--out",type=Path,required=True);args=p.parse_args()
    secret=os.getenv("AUTH_SECRET","")
    if len(secret)<32:raise SystemExit("Set the new staging AUTH_SECRET privately first.")
    password=getpass.getpass("Synthetic staging admin temporary password (12+ chars): ")
    if len(password)<12 or password!=getpass.getpass("Confirm password: "):raise SystemExit("Password mismatch or too short.")
    salt=secrets.token_bytes(16)
    proof=hashlib.pbkdf2_hmac("sha256",password.encode(),salt,600000)
    digest=hmac.new(secret.encode(),b"app-password-v1\0"+salt+proof,hashlib.sha256).hexdigest()
    data={"users":[{"id":"usr_auth_stage_admin","username":"stageadmin","display_name":"Synthetic App Auth Admin","role":"admin","active":True,"salt":salt.hex(),"password_hash":digest,"password_scheme":"browser-pbkdf2-sha256-600k-hmac-v1","password_iterations":600000,"must_change_password":True}],"events":[],"people":[],"shifts":[],"assignments":[],"templates":[],"settings":{"email_enabled":False,"sms_enabled":False}}
    payload=json.dumps(data,separators=(",",":")).replace("'","''")
    sql="INSERT INTO state_chunks(seq,payload) VALUES (0,'"+payload+"');\n"
    fd=os.open(args.out,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"w") as f:f.write(sql)
    print("Synthetic admin seed created; will fail if state_chunks already has row 0. No remote changes.")
if __name__=="__main__":main()
