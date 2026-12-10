#!/usr/bin/env python3
"""
Radar de Amenazas — servidor web + sincronización programada.

Uso:
    python3 server.py                 # http://localhost:8787
    python3 server.py --port 9000 --interval 30
    NVD_API_KEY=xxxx python3 server.py  (opcional, acelera NVD)

Sin dependencias externas: solo biblioteca estándar.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import threading
import time
from datetime import datetime, timezone
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import collector

BASE = Path(__file__).resolve().parent
CFG = BASE / "config"
DB_PATH = BASE / "data" / "radar.db"
LOCK = threading.Lock()
SYNC = {"running": False, "last": None, "next": None, "error": ""}


# ------------------------------------------------------------------ config
def load(name: str):
    return json.loads((CFG / f"{name}.json").read_text(encoding="utf-8"))


def save(name: str, data):
    tmp = CFG / f"{name}.json.tmp"
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(CFG / f"{name}.json")


# ---------------------------------------------------------------------- db
def db():
    DB_PATH.parent.mkdir(exist_ok=True)
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    c.executescript("""
    CREATE TABLE IF NOT EXISTS alerts(
      id TEXT PRIMARY KEY, source_id TEXT, source_name TEXT, source_kind TEXT,
      title TEXT, link TEXT, summary TEXT, published TEXT, first_seen TEXT,
      cves TEXT, cvss REAL, in_kev INT, severity TEXT, stack_ids TEXT,
      archived INT DEFAULT 0, archived_at TEXT);
    CREATE TABLE IF NOT EXISTS source_status(
      source_id TEXT PRIMARY KEY, ok INT, items INT, recent INT, error TEXT, checked TEXT);
    CREATE INDEX IF NOT EXISTS ix_pub ON alerts(published);
    """)
    cols = [r[1] for r in c.execute("PRAGMA table_info(source_status)")]
    if "detail" not in cols:
        c.execute("ALTER TABLE source_status ADD COLUMN detail TEXT")
    return c


def row(r):
    d = dict(r)
    d["cves"] = json.loads(d["cves"] or "[]")
    d["stack_ids"] = json.loads(d["stack_ids"] or "[]")
    d["in_kev"] = bool(d["in_kev"])
    d["archived"] = bool(d["archived"])
    return d


def run_sync():
    with LOCK:
        if SYNC["running"]:
            return False
        SYNC["running"] = True
    try:
        sources, stack, crit = load("sources"), load("stack"), load("criteria")
        items, status = collector.collect(sources, stack, crit)
        now = datetime.now(timezone.utc).isoformat()
        with db() as c:
            for it in items:
                c.execute("""
                INSERT INTO alerts(id,source_id,source_name,source_kind,title,link,summary,
                  published,first_seen,cves,cvss,in_kev,severity,stack_ids)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET severity=excluded.severity,
                  stack_ids=excluded.stack_ids, cvss=COALESCE(excluded.cvss,alerts.cvss),
                  in_kev=excluded.in_kev, summary=excluded.summary""",
                          (it["id"], it["source_id"], it["source_name"], it["source_kind"],
                           it["title"], it["link"], it["summary"], it["published"], now,
                           json.dumps(it["cves"]), it["cvss"], int(it["in_kev"]),
                           it["severity"], json.dumps(it["stack_ids"])))
            for sid, st in status.items():
                c.execute("INSERT OR REPLACE INTO source_status(source_id,ok,items,recent,error,checked,detail) "
                          "VALUES(?,?,?,?,?,?,?)",
                          (sid, int(st["ok"]), st["items"], st["recent"], st["error"], st["checked"],
                           json.dumps(st.get("detail")) if st.get("detail") else None))
        SYNC.update(last=now, error="")
        ok = sum(1 for s in status.values() if s["ok"])
        print(f"[sync] {now} · {len(items)} entradas · {ok}/{len(status)} fuentes OK")
    except Exception as e:
        SYNC["error"] = str(e)
        print("[sync] error:", e)
    finally:
        SYNC["running"] = False
    return True


def rematch():
    """Recalcula stack y severidad de lo guardado (tras editar stack o criterios)."""
    stack, crit = load("stack"), load("criteria")
    types = {s["id"]: s.get("type", "rss") for s in load("sources")}
    with db() as c:
        for r in c.execute("SELECT * FROM alerts").fetchall():
            it = row(r)
            it["declared_severity"] = "critico" if it["in_kev"] else None
            ids = collector.assign_stack(it, stack, types.get(it["source_id"], ""))
            c.execute("UPDATE alerts SET stack_ids=?, severity=? WHERE id=?",
                      (json.dumps(ids),
                       collector.score_severity(it, crit), it["id"]))


def state():
    sources, stack, crit = load("sources"), load("stack"), load("criteria")
    days = int(crit.get("window_days", 31))
    with db() as c:
        alerts = [row(r) for r in c.execute(
            "SELECT * FROM alerts WHERE published >= datetime('now', ?) OR archived=1 "
            "ORDER BY published DESC LIMIT 4000", (f"-{days} days",)).fetchall()]
        st = {}
        for r in c.execute("SELECT * FROM source_status"):
            d = dict(r)
            d["detail"] = json.loads(d["detail"]) if d.get("detail") else None
            st[r["source_id"]] = d
    return {"org": crit.get("org_name", "Mi organización"), "sources": sources,
            "stack": stack, "criteria": crit, "alerts": alerts, "source_status": st,
            "sync": SYNC, "generated": datetime.now(timezone.utc).isoformat()}


# ------------------------------------------------------------------- http
class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=str(BASE / "static"), **kw)

    def log_message(self, fmt, *args):
        pass

    def send_json(self, obj, code=200):
        b = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"null")

    def do_GET(self):
        if self.path.startswith("/api/state"):
            return self.send_json(state())
        return super().do_GET()

    def do_POST(self):
        p = self.path
        try:
            if p == "/api/sync":
                threading.Thread(target=run_sync, daemon=True).start()
                return self.send_json({"started": not SYNC["running"]})
            if p in ("/api/stack", "/api/sources", "/api/criteria"):
                name = p.rsplit("/", 1)[1]
                data = self.body()
                if name != "criteria" and not isinstance(data, list):
                    return self.send_json({"error": "se esperaba una lista"}, 400)
                save(name, data)
                if name in ("stack", "criteria"):
                    rematch()
                return self.send_json({"ok": True})
            if p.startswith("/api/alerts/") and p.endswith(("/archive", "/restore")):
                aid = p.split("/")[3]
                arch = p.endswith("/archive")
                with db() as c:
                    c.execute("UPDATE alerts SET archived=?, archived_at=? WHERE id=?",
                              (int(arch), datetime.now(timezone.utc).isoformat() if arch else None, aid))
                return self.send_json({"ok": True})
        except Exception as e:
            return self.send_json({"error": str(e)}, 500)
        self.send_json({"error": "ruta no encontrada"}, 404)


def scheduler(minutes: int):
    while True:
        run_sync()
        SYNC["next"] = datetime.fromtimestamp(time.time() + minutes * 60, timezone.utc).isoformat()
        time.sleep(minutes * 60)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--interval", type=int, default=60, help="minutos entre sincronizaciones")
    ap.add_argument("--no-sync", action="store_true", help="no sincronizar al iniciar")
    a = ap.parse_args()
    db().close()
    if not a.no_sync:
        threading.Thread(target=scheduler, args=(a.interval,), daemon=True).start()
    print(f"Radar de Amenazas en http://{a.host}:{a.port}  (sincroniza cada {a.interval} min)")
    ThreadingHTTPServer((a.host, a.port), Handler).serve_forever()
