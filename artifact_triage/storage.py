import contextlib
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import uuid

from .sandbox import STAGES


def ps_profile(name):
    return Path(name).suffix.lower() in (".ps1", ".psm1")


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


class Full(Exception):
    pass


class Store:
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.root.mkdir(mode=0o700,parents=True,exist_ok=True)
        if self.root.stat().st_uid != os.getuid() or self.root.stat().st_mode & 0o077:
            raise RuntimeError("ATW_DATA must be owned by this user and have mode 0700.")
        self.blobs = self.root/"objects"
        self.tmp = self.root/"staging"
        for d in (self.blobs,self.tmp):
            if d.is_symlink():
                raise RuntimeError("Data directories must not be symbolic links.")
            d.mkdir(mode=0o700,exist_ok=True)
            if d.stat().st_uid != os.getuid() or d.stat().st_mode & 0o077:
                raise RuntimeError("ATW_DATA subdirectory permissions are insufficient.")
        for name in ("cases.sqlite3","instance.lock","cases.sqlite3-wal","cases.sqlite3-shm"):
            if (self.root/name).is_symlink():
                raise RuntimeError("Unexpected symbolic link in ATW_DATA.")
        self.lock = (self.root/"instance.lock").open("a")
        fcntl.flock(self.lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        try:
            with self.db() as c:
                c.execute("PRAGMA journal_mode=WAL")
                c.executescript("""
                CREATE TABLE IF NOT EXISTS samples(sha256 TEXT PRIMARY KEY, md5 TEXT NOT NULL, sha1 TEXT NOT NULL,
                  name TEXT NOT NULL, size INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, sha TEXT NOT NULL REFERENCES samples(sha256),
                  created TEXT NOT NULL, finished TEXT, status TEXT NOT NULL, verdict TEXT, report TEXT, error TEXT);
                CREATE INDEX IF NOT EXISTS runs_sha ON runs(sha,created DESC);
                CREATE TABLE IF NOT EXISTS stages(run_id TEXT NOT NULL REFERENCES runs(id), stage TEXT NOT NULL,
                  status TEXT NOT NULL, message TEXT NOT NULL DEFAULT '', elapsed_ms INTEGER DEFAULT 0, raw TEXT,
                  PRIMARY KEY(run_id,stage));
                CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY, at TEXT NOT NULL, action TEXT NOT NULL, run_id TEXT);
                """)
                if "submitted_name" not in {r[1] for r in c.execute("PRAGMA table_info(runs)")}:
                    c.execute("ALTER TABLE runs ADD COLUMN submitted_name TEXT")
                if "analysis_profile" not in {r[1] for r in c.execute("PRAGMA table_info(runs)")}:
                    c.execute("ALTER TABLE runs ADD COLUMN analysis_profile TEXT NOT NULL DEFAULT ''")
                c.execute("CREATE INDEX IF NOT EXISTS runs_profile ON runs(sha,analysis_profile,created DESC)")
                c.execute("UPDATE runs SET status='queued',error=NULL WHERE status='running'")
                c.execute("UPDATE stages SET status='pending',message='',raw=NULL,elapsed_ms=0 WHERE run_id IN (SELECT id FROM runs WHERE status='queued')")
                known = {r[0] for r in c.execute("SELECT sha256 FROM samples")}
            for p in self.tmp.glob("upload-*"):
                p.unlink(missing_ok=True)
            for p in self.blobs.iterdir():
                if len(p.name)==64 and all(ch in "0123456789abcdef" for ch in p.name) and p.is_file() and p.name not in known:
                    p.unlink()
        except BaseException:
            self.close()
            raise

    @contextlib.contextmanager
    def db(self):
        d = sqlite3.connect(self.root/"cases.sqlite3",timeout=15)
        d.row_factory = sqlite3.Row
        d.execute("PRAGMA foreign_keys=ON")
        try:
            with d:
                yield d
        finally:
            d.close()

    def close(self):
        fcntl.flock(self.lock,fcntl.LOCK_UN)
        self.lock.close()

    @staticmethod
    def event(c,action,rid):
        c.execute("INSERT INTO audit(at,action,run_id) VALUES(?,?,?)",(now(),action,rid))
        c.execute("DELETE FROM audit WHERE seq < (SELECT MAX(seq)-1500 FROM audit)")

    def create_run(self,c,sha,name=None,profile=""):
        if c.execute("SELECT COUNT(*) FROM runs").fetchone()[0]>=160:
            raise Full("Local limit of 160 analysis runs reached.")
        rid = uuid.uuid4().hex[:16]
        c.execute("INSERT INTO runs(id,sha,created,status,submitted_name,analysis_profile) VALUES(?,?,?,'queued',?,?)",(rid,sha,now(),name,profile))
        c.executemany("INSERT INTO stages(run_id,stage,status) VALUES(?,?,'pending')",[(rid,k) for k in (*STAGES,"ai")])
        self.event(c,"queued",rid)
        return rid

    @staticmethod
    def matching_run(c, sha, name, active_only=False,profile=""):
        rows = c.execute("""SELECT r.id, COALESCE(r.submitted_name,s.name) AS name, r.status
                            FROM runs r JOIN samples s ON s.sha256=r.sha WHERE r.sha=? AND r.analysis_profile=?
                            ORDER BY r.created DESC,r.rowid DESC""", (sha,profile))
        return next((r["id"] for r in rows if ps_profile(r["name"]) == ps_profile(name)
                     and (not active_only or r["status"] in ("queued","running"))), None)

    def ingest(self, temp, hashes, size, name, profile=""):
        sha = hashes["sha256"]
        with self.db() as c:
            c.execute("BEGIN IMMEDIATE")
            latest = self.matching_run(c, sha, name, profile=profile)
            if latest:
                self.event(c,"duplicate",latest)
                return latest,True
            if c.execute("SELECT 1 FROM samples WHERE sha256=?", (sha,)).fetchone():
                return self.create_run(c, sha, name, profile), False
            if c.execute("SELECT COUNT(*) FROM samples").fetchone()[0]>=64:
                raise Full("Local limit of 64 distinct samples reached.")
            c.execute("INSERT INTO samples VALUES(?,?,?,?,?)",(sha,hashes["md5"],hashes["sha1"],name,size))
            rid = self.create_run(c,sha,name,profile)
            os.chmod(temp,0o400)
            os.replace(temp,self.blobs/sha)
        return rid,False

    def retry(self,rid,profile=""):
        with self.db() as c:
            c.execute("BEGIN IMMEDIATE")
            r = c.execute("""SELECT r.sha, COALESCE(r.submitted_name,s.name) AS name
                             FROM runs r JOIN samples s ON r.sha=s.sha256 WHERE id=?""", (rid,)).fetchone()
            if not r:
                raise KeyError(rid)
            active = self.matching_run(c, r["sha"], r["name"], active_only=True,profile=profile)
            if active:
                return active,True
            return self.create_run(c,r["sha"],r["name"],profile),False

    def claim(self,profile=""):
        with self.db() as c:
            c.execute("BEGIN IMMEDIATE")
            r = c.execute("SELECT id,sha,submitted_name FROM runs WHERE status='queued' ORDER BY created,rowid LIMIT 1").fetchone()
            if not r:
                return None
            c.execute("UPDATE runs SET status='running',analysis_profile=? WHERE id=?",(profile,r["id"]))
            self.event(c,"started",r["id"])
            sample = dict(c.execute("SELECT * FROM samples WHERE sha256=?", (r["sha"],)).fetchone())
            sample["name"] = r["submitted_name"] or sample["name"]
            return r["id"],sample

    def stage(self,rid,key,status,message="",ms=0,raw=None):
        with self.db() as c:
            c.execute("UPDATE stages SET status=?,message=?,elapsed_ms=?,raw=? WHERE run_id=? AND stage=?",
                      (status,message,ms,json.dumps(raw,ensure_ascii=False) if raw is not None else None,rid,key))

    def finish(self,rid,report=None,error=None):
        with self.db() as c:
            c.execute("UPDATE runs SET status=?,finished=?,verdict=?,report=?,error=? WHERE id=?",
                      ("failed" if error else "done",now(),report["verdict"]["label"] if report else None,
                       json.dumps(report,ensure_ascii=False) if report else None,error,rid))
            if error:
                c.execute("UPDATE stages SET status='error',message=? WHERE run_id=? AND status='running'",(error,rid))
                c.execute("UPDATE stages SET status='skipped',message='Analysis interrupted.' WHERE run_id=? AND status='pending'",(rid,))
            self.event(c,"failed" if error else "completed",rid)

    def rows(self,rid=None):
        with self.db() as c:
            sql = """SELECT r.id,r.created,r.finished,r.status,r.verdict,r.error,r.analysis_profile,COALESCE(r.submitted_name,s.name) AS name,s.size,s.sha256
                     FROM runs r JOIN samples s ON s.sha256=r.sha """
            if rid is None:
                rows = [dict(r) for r in c.execute(sql+"ORDER BY r.created DESC,r.rowid DESC")]
                return rows
            r = c.execute(sql+"WHERE r.id=?",(rid,)).fetchone()
            if r is None:
                raise KeyError(rid)
            stages = [dict(s) for s in c.execute("SELECT stage AS id,status,message,elapsed_ms FROM stages WHERE run_id=? ORDER BY rowid",(rid,))]
            return {**dict(r),"stages":stages}

    def json_field(self,rid,stage=None):
        with self.db() as c:
            if stage:
                row = c.execute("SELECT raw FROM stages WHERE run_id=? AND stage=?",(rid,stage)).fetchone()
            else:
                row = c.execute("SELECT report FROM runs WHERE id=?",(rid,)).fetchone()
            if not row:
                raise KeyError(rid)
            return json.loads(row[0]) if row[0] else None
