from workers import WorkerEntrypoint,Response
from urllib.parse import urlsplit
import json
from runtime import Transaction,current,Conflict,StorageError,access_account,access_login_url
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
        user_id,auth_status=await access_account(self.ctx,self.env,request.headers)
        if not user_id:
            if (auth_status=="no_assertion" or auth_status.startswith("invalid_assertion")) and path=="/" and method=="GET":
                # An explicit sign-in link avoids loops when the edge callback does not deliver a token.
                try:login=access_login_url(self.env)
                except ValueError:return error(503,"Access configuration unavailable")
                from html import escape
                return Response('<!doctype html><html lang="de"><meta charset="utf-8"><title>Höckeler Anmeldung</title><h1>Cloudflare-Anmeldung erforderlich</h1><p>Die Anwendung hat noch keine gültige Access-Identität erhalten.</p><a href="'+escape(login,quote=True)+'">Per E-Mail anmelden</a></html>',status=401,headers={**SECURITY,"Content-Type":"text/html; charset=utf-8"})
            if auth_status.startswith("invalid_assertion:"):return error(403,"Cloudflare Access assertion invalid ("+auth_status.split(":",1)[1]+")")
            return error(403,{"no_assertion":"Cloudflare Access assertion missing","invalid_assertion":"Cloudflare Access assertion invalid","unmapped":"Cloudflare Access identity is not assigned to an application account","mapping_unavailable":"Access account mapping unavailable","configuration_missing":"Access configuration unavailable"}.get(auth_status,"Access denied"))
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
            if origin and origin!=url.scheme+"://"+url.netloc:return error(403,"cross-origin request denied")
            if request.headers.get("Sec-Fetch-Site")=="cross-site":return error(403,"cross-site request denied")
        try:
            s=secret(self.env)
            headers={k:request.headers.get(k) or "" for k in ("Cookie","Content-Type")}
            headers.update({"Host":url.netloc,"X-Forwarded-Proto":url.scheme})
            body=b""
            if method in ("POST","PATCH"):
                length=request.headers.get("Content-Length")
                if length and int(length)>29*1024*1024:return error(413,"body too large")
                body=await request.bytes()
                if len(body)>29*1024*1024:return error(413,"body too large")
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
                tx=Transaction(self.env,domain._ensure_keys(data),s,dirty=before!=json.dumps(data,sort_keys=True),access_user_id=user_id,access_mode=True)
                if not any(u.get("id")==user_id and u.get("active",True) for u in tx.data.get("users",[])):
                    return error(403,"Application account is not active")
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
    async def scheduled(self,controller):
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
