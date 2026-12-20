from workers import WorkerEntrypoint,Response
from urllib.parse import urlsplit
import json
from runtime import Transaction,current,Conflict,StorageError
from store import Store
import domain
from bundled_assets import ASSETS

SECURITY={
    "Cache-Control":"no-store",
    "X-Content-Type-Options":"nosniff",
    "X-Frame-Options":"DENY",
    "Referrer-Policy":"no-referrer",
    "Permissions-Policy":"camera=(), microphone=(), geolocation=()",
}

def error(status,message):return Response.json({"error":message},status=status,headers=SECURITY)
def secret(env):
    value=str(getattr(env,"AUTH_SECRET","") or "")
    if len(value)<32:raise StorageError("AUTH_SECRET is not configured")
    return value

class Default(WorkerEntrypoint):
    async def fetch(self,request):
        url=urlsplit(request.url)
        path=url.path
        method=request.method.upper()
        if not path.startswith("/api/") and not path.startswith("/calendar/"):
            if method not in ("GET","HEAD"):return error(405,"method not allowed")
            asset_path="/index.html" if path=="/" or path.startswith("/invite/") else path
            asset=ASSETS.get(asset_path)
            if asset is None:return error(404,"Not found")
            mime,payload=asset
            return Response(payload if method=="GET" else None,status=200,headers={**SECURITY,"Content-Type":mime})
        if method not in ("GET","POST","PATCH","DELETE"):return error(405,"method not allowed")
        if method!="GET":
            origin=request.headers.get("Origin")
            if origin!=url.scheme+"://"+url.netloc:return error(403,"cross-origin request denied")
            if request.headers.get("Sec-Fetch-Site")=="cross-site":return error(403,"cross-site request denied")
        try:
            s=secret(self.env)
            headers={k:request.headers.get(k) or "" for k in ("Cookie","Content-Type")}
            headers.update({"Host":url.netloc,"X-Forwarded-Proto":url.scheme})
            body=b""
            if url.scheme!="https":return error(403,"HTTPS required")
            if method in ("POST","PATCH"):
                length=request.headers.get("Content-Length")
                if length and int(length)>29*1024*1024:return error(413,"body too large")
                body=await request.bytes()
                if len(body)>29*1024*1024:return error(413,"body too large")
                if (path.startswith("/api/auth/") or path in ("/api/login","/api/change-password","/api/complete-password-reset","/api/request-password-reset","/api/accept-invite")) and len(body)>8192:return error(413,"body too large")
                try:
                    if not isinstance(json.loads(body or b"{}"),dict):return error(400,"JSON object required")
                except ValueError:return error(400,"invalid JSON")
            headers["Content-Length"]=str(len(body))
            store=Store(self.env.DB)
            lease=await store.acquire()
            context=None
            try:
                data=await store.load()
                before=json.dumps(data,sort_keys=True)
                tx=Transaction(self.env,domain._ensure_keys(data),s,dirty=before!=json.dumps(data,sort_keys=True),access_mode=False)
                context=current.set(tx)
                handler=domain.Handler(path+("?" + url.query if url.query else ""),headers,body,request.headers.get("CF-Connecting-IP") or "unknown")
                await getattr(handler,"do_"+method)()
                if tx.dirty:
                    if not any(u.get("role")=="admin" and u.get("active",True) for u in tx.data.get("users",[])):return error(409,"at least one active admin is required")
                    await store.commit(lease,tx.data)
                    for key in tx.deletes:
                        try:await self.env.DOCUMENTS.delete(key)
                        except Exception:print("Document cleanup pending")
                headers={**handler.response_headers,**SECURITY}
                headers.pop("Content-Length",None)
                return Response(handler.wfile.getvalue(),status=handler.status,headers=headers)
            finally:
                if context is not None:current.reset(context)
                await store.release(lease)
        except Conflict:return error(409,"Concurrent operation; reload and retry")
        except StorageError:return error(503,"Storage or configuration unavailable")
        except Exception:
            print("Worker request failed")
            return error(500,"Request failed")
    async def scheduled(self,controller,*args):
        if str(getattr(self.env,"ENABLE_CRON","false")).lower()!="true":return
        store=Store(self.env.DB)
        lease=await store.acquire()
        context=None
        try:
            tx=Transaction(self.env,domain._ensure_keys(await store.load()),secret(self.env))
            context=current.set(tx)
            await domain._process_automatic_reminders()
            if tx.dirty:await store.commit(lease,tx.data)
        finally:
            if context is not None:current.reset(context)
            await store.release(lease)
