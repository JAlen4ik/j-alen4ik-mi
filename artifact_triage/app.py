import asyncio
from contextlib import asynccontextmanager
import hashlib
import os
from pathlib import Path
import re
import tempfile
from urllib.parse import unquote, urlsplit

from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from . import VERSION
from .behavior import explain_behavior
from .pdfout import make_pdf
from .report import explain_checks, markdown, TITLES
from .service import Engine
from .storage import Full

MAX = 12*1024*1024
WEB = Path(__file__).with_name("web")
HOSTS = {"localhost","127.0.0.1","::1"}


def safe_name(s):
    val = unquote(s).replace("\\","/").split("/")[-1]
    return re.sub(r"[\x00-\x1f\x7f<>:\u202a-\u202e\u2066-\u2069]", "_",val).strip()[:140] or "sample.bin"


def create_app(root=None,policy_path=None):
    @asynccontextmanager
    async def life(app):
        os.umask(0o077)
        app.state.engine = Engine(root or os.getenv("ATW_DATA",str(Path.home()/".local/share/artifact_triage")),policy_path or os.getenv("ATW_POLICY"))
        app.state.upload_slots = asyncio.Semaphore(2)
        try:
            yield
        finally:
            app.state.engine.close()

    app = FastAPI(title="J_Alen4ik MI — Static File Triage",version=VERSION,lifespan=life,
                  docs_url=None,redoc_url=None,openapi_url="/api/openapi.json")

    @app.middleware("http")
    async def boundary(request,call_next):
        authority = request.headers.get("host","")
        try:
            parsed = urlsplit("//"+authority)
            safe = parsed.hostname in HOSTS and not parsed.username and not parsed.password and not parsed.path and not parsed.query and not parsed.fragment
            _ = parsed.port
        except ValueError:
            safe = False
        if not safe:
            return JSONResponse({"detail":"Only local Host values are accepted."},400)
        if request.method not in ("GET","HEAD"):
            origin = request.headers.get("origin")
            if request.headers.get("x-atw-request")!="1" or (origin and origin!="http://"+authority):
                return JSONResponse({"detail":"Invalid origin or missing X-ATW-Request header."},403)
        response = await call_next(request)
        response.headers.update({"Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
                                 "X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer","X-Frame-Options":"DENY","Cache-Control":"no-store"})
        return response

    @app.exception_handler(KeyError)
    async def missing(req,exc):
        return JSONResponse({"detail":"Analysis or stage not found."},404)

    @app.exception_handler(Full)
    async def quota(req,exc):
        return JSONResponse({"detail":str(exc)},507)

    def eng():
        return app.state.engine

    def ready():
        if eng().check["status"]!="ok":
            raise HTTPException(503,"Isolation check failed. See Settings.")

    @app.get("/")
    def home():
        return FileResponse(WEB/"index.html")

    @app.get("/api/settings")
    def settings():
        e = eng()
        return {"version":VERSION,"max_bytes":MAX,"parallel_jobs":1,"max_samples":64,"max_runs":160,
                "sandbox":e.check,"model":e.model or None,"endpoint":e.base if e.model else None,
                "policy_sha256":e.policy_hash,"analysis_profile":e.analysis_profile,"catalog":e.catalog,"stage_names":TITLES,"mode":"local_static"}

    @app.get("/api/analyses")
    def history():
        return eng().store.rows()

    @app.get("/api/audit")
    def audit():
        with eng().store.db() as c:
            return [dict(r) for r in c.execute("SELECT at,action,run_id FROM audit ORDER BY seq DESC LIMIT 40")]

    @app.post("/api/samples",status_code=202)
    async def upload(request:Request):
        ready()
        if request.headers.get("content-type","").split(";")[0]!="application/octet-stream":
            raise HTTPException(415,"Send file bytes as application/octet-stream.")
        length = request.headers.get("content-length")
        if length and (not length.isdigit() or len(length)>10 or int(length)>MAX):
            raise HTTPException(413,"File size limit is 12 MiB.")
        if app.state.upload_slots.locked():
            raise HTTPException(429,"Both upload slots are busy.")
        async with app.state.upload_slots:
            fd, name = tempfile.mkstemp(prefix="upload-",dir=eng().store.tmp)
            try:
                hashes = {k:hashlib.new(k,usedforsecurity=False) for k in ("md5","sha1","sha256")}
                size = 0
                try:
                    async with asyncio.timeout(45):
                        with os.fdopen(fd,"wb") as out:
                            async for chunk in request.stream():
                                size += len(chunk)
                                if size>MAX:
                                    raise HTTPException(413,"File size limit is 12 MiB.")
                                for h in hashes.values():
                                    h.update(chunk)
                                out.write(chunk)
                except TimeoutError:
                    raise HTTPException(408,"Upload timed out.")
                if not size:
                    raise HTTPException(422,"Empty file.")
                rid, duplicate = eng().store.ingest(name,{k:v.hexdigest() for k,v in hashes.items()},size,
                                                     safe_name(request.headers.get("x-sample-name","sample.bin")), eng().analysis_profile)
            finally:
                Path(name).unlink(missing_ok=True)
        eng().wake.set()
        return JSONResponse({"id":rid,"duplicate":duplicate},200 if duplicate else 202)

    @app.get("/api/analyses/{rid}")
    def detail(rid:str):
        return eng().store.rows(rid)

    @app.post("/api/analyses/{rid}/retry",status_code=202)
    def retry(rid:str):
        ready()
        new, duplicate = eng().store.retry(rid,eng().analysis_profile)
        eng().wake.set()
        return {"id":new,"duplicate":duplicate}

    @app.get("/api/analyses/{rid}/raw/{stage}")
    def raw(rid:str,stage:str):
        res = eng().store.json_field(rid,stage)
        if res is None:
            raise HTTPException(409,"Stage is not complete.")
        return res

    @app.get("/api/analyses/{rid}/report")
    def report(rid:str,format:str="json",include_raw:bool=False):
        r = eng().store.json_field(rid)
        if r is None:
            raise HTTPException(409,"Report unavailable.")
        if "checks" not in r["verdict"]:
            r["verdict"]["checks"] = explain_checks(r)
        if "behavior" not in r:
            r["behavior"] = explain_behavior(r)
            r["behavior"]["archived"] = True
        if format=="json":
            if include_raw:
                r["raw_outputs"] = {stage:eng().store.json_field(rid,stage) for stage in TITLES}
            return r
        headers = {"Content-Disposition":'attachment; filename="ATW-'+rid+'.'+("pdf" if format=="pdf" else "md")+'"'}
        if format=="md":
            return Response(markdown(r),media_type="text/markdown",headers=headers)
        if format=="pdf":
            return Response(make_pdf(r),media_type="application/pdf",headers=headers)
        raise HTTPException(400,"Supported formats are json, md and pdf.")

    app.mount("/assets",StaticFiles(directory=WEB),name="assets")
    return app


app = create_app()
