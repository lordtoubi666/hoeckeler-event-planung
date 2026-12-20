"""D1 serialized snapshot backend, with lease fencing and atomic batch writes."""
import json,time,secrets
from runtime import Conflict,StorageError
CHUNK_CHARS=128000
MAX_CHUNKS=64
LEASE_SECONDS=90

def encode_chunks(data):
    raw=json.dumps(data,ensure_ascii=False,separators=(",",":"))
    chunks=[raw[i:i+CHUNK_CHARS] for i in range(0,len(raw),CHUNK_CHARS)]
    if len(chunks)>MAX_CHUNKS:raise StorageError("state exceeds staging storage capacity")
    return chunks

class Store:
    def __init__(self,db):self.db=db
    def statement(self,sql,*params):return self.db.prepare(sql).bind(*params)
    async def acquire(self):
        token=secrets.token_hex(24)
        now=int(time.time())
        r=await self.statement("UPDATE state_head SET lease=?,lease_until=? WHERE id=1 AND (lease IS NULL OR lease_until<=?)",token,now+LEASE_SECONDS,now).run()
        if r["meta"]["changes"]!=1:raise Conflict("another operation is in progress")
        return token
    async def load(self):
        r=await self.db.prepare("SELECT payload FROM state_chunks ORDER BY seq").all()
        chunks=[str(x["payload"]) for x in r["results"]]
        if not chunks:raise StorageError("D1 not initialized")
        return json.loads("".join(chunks))
    async def commit(self,token,data):
        chunks=encode_chunks(data)
        now=int(time.time())
        fence="EXISTS(SELECT 1 FROM state_head WHERE id=1 AND lease=? AND lease_until>?)"
        statements=[self.statement("DELETE FROM state_chunks WHERE "+fence,token,now)]
        statements.extend(self.statement("INSERT INTO state_chunks(seq,payload) SELECT ?,? WHERE "+fence,n,c,token,now) for n,c in enumerate(chunks))
        statements.append(self.statement("UPDATE state_head SET revision=revision+1 WHERE id=1 AND lease=? AND lease_until>?",token,now))
        results=await self.db.batch(statements)
        if results[-1]["meta"]["changes"]!=1:raise Conflict("write lease expired; retry after reloading")
    async def release(self,token):
        await self.statement("UPDATE state_head SET lease=NULL,lease_until=0 WHERE id=1 AND lease=?",token).run()
