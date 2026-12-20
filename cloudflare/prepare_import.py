"""Validate a v55 /api/backup export and matching upload folder; never upload automatically."""
import argparse, hashlib, json, os, re, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent/"src"))
from store import encode_chunks
from runtime import key

def prepare(backup,uploads,out):
    data=json.loads(backup.read_text(encoding="utf-8"))
    if not isinstance(data,dict) or not all(isinstance(data.get(k),list) for k in ("users","events","people","shifts","assignments","templates")):
        raise ValueError("Not a complete app backup")
    if not any(u.get("role")=="admin" and u.get("active",True) and u.get("salt") and u.get("password_hash") for u in data["users"]):
        raise ValueError("Backup needs at least one active admin and password hash")
    files=[]
    for event in data["events"]:
        for doc in event.get("documents",[]):
            object_key=key(event["id"],doc["stored_name"])
            path=uploads/event["id"]/doc["stored_name"]
            if not path.is_file() or path.is_symlink():raise ValueError(f"Missing or unsafe document: {path}")
            size=path.stat().st_size
            if size!=doc.get("size",size):raise ValueError(f"Document size mismatch: {path}")
            files.append({"key":object_key,"size":size,"sha256":hashlib.file_digest(path.open("rb"),"sha256").hexdigest(),"local_path":str(path.resolve())})
    encode_chunks(data)  # validate runtime capacity
    raw=json.dumps(data,ensure_ascii=False,separators=(",",":"))
    chunks=[raw[i:i+16000] for i in range(0,len(raw),16000)]
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    if os.name!="nt":os.chmod(out,0o700)
    # D1 SQL statements have a size limit; stage the input in small statements.
    # Finalize with a single insert-select, which fails if a live snapshot exists.
    quote=lambda s:"'"+s.replace("'","''")+"'"
    sql="CREATE TABLE IF NOT EXISTS import_chunks(seq INTEGER PRIMARY KEY,payload TEXT NOT NULL);\n"
    sql+="".join(f"INSERT INTO import_chunks(seq,payload) VALUES({i},{quote(c)});\n" for i,c in enumerate(chunks))
    # No DELETE or REPLACE: the final insert is atomic and refuses an existing snapshot.
    sql+=f"INSERT INTO state_chunks(seq,payload) SELECT seq,payload FROM import_chunks WHERE (SELECT count(*) FROM import_chunks)={len(chunks)} ORDER BY seq;\n"
    for name,value in {
        "seed.sql":sql,
        "documents.json":json.dumps(files,indent=2),
        "verification.json":json.dumps({"backup_sha256":hashlib.sha256(backup.read_bytes()).hexdigest(),"counts":{k:len(v) for k,v in data.items() if isinstance(v,list)},"documents":len(files),"chunks":len(chunks)},indent=2)
    }.items():
        p=out/name
        with p.open("x",encoding="utf-8") as f:f.write(value)
        if os.name!="nt":os.chmod(p,0o600)
    return len(chunks),len(files)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--backup",type=Path,required=True);p.add_argument("--uploads",type=Path,required=True);p.add_argument("--out",type=Path,required=True)
    a=p.parse_args();chunks,files=prepare(a.backup,a.uploads,a.out)
    print(f"Validated: {chunks} state chunks, {files} documents. No remote changes.")
