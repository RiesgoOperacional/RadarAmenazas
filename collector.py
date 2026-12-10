"""
Colector de inteligencia de amenazas.

Descarga las fuentes configuradas (RSS 2.0, RSS 1.0/RDF, Atom, JSON Feed,
catálogo KEV de CISA, API de NVD y API de avisos de Broadcom/VMware),
normaliza cada entrada, la cruza con el stack tecnológico y le asigna
severidad según los criterios configurados.

Solo usa la biblioteca estándar de Python 3.9+.
"""
from __future__ import annotations

import hashlib
import html
import json
import os
import re
import time
import urllib.parse
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

UA = "Mozilla/5.0 (RadarAmenazas/1.0; +threat-intel-collector)"
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
CVSS_RE = re.compile(
    r"CVSS(?:\s*v?\d(?:\.\d)?)?(?:\s*base)?(?:\s*score)?\s*[:=]?\s*(\d{1,2}(?:\.\d)?)", re.I
)
TAG_RE = re.compile(r"<[^>]+>")
SEV_ORDER = ["bajo", "medio", "alto", "critico"]


# --------------------------------------------------------------------- HTTP
def http_get(url: str, timeout: int = 25, data: bytes | None = None,
             headers: dict | None = None) -> bytes:
    h = {"User-Agent": UA, "Accept": "*/*"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, data=data, headers=h,
                                 method="POST" if data else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


# ------------------------------------------------------------------ helpers
def clean(text: str | None, limit: int = 900) -> str:
    if not text:
        return ""
    t = html.unescape(TAG_RE.sub(" ", text))
    t = re.sub(r"\s+", " ", t).strip()
    return t[:limit]


def parse_date(s: str | None) -> datetime | None:
    if not s:
        return None
    s = s.strip()
    try:
        d = parsedate_to_datetime(s)
        if d:
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except Exception:
        pass
    try:
        iso = s.replace("Z", "+00:00")
        iso = re.sub(r"(\.\d{6})\d+", r"\1", iso)
        d = datetime.fromisoformat(iso)
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except Exception:
        pass
    for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%m/%d/%Y"):
        try:
            return datetime.strptime(s[:10], fmt).replace(tzinfo=timezone.utc)
        except Exception:
            pass
    return None


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def make_item(src, title, link, summary, published, extra=None) -> dict:
    title = clean(title, 300)
    summary = clean(summary)
    pub = parse_date(published) if isinstance(published, str) else published
    key = (link or "") + "|" + title
    it = {
        "id": hashlib.sha1(key.encode("utf-8", "ignore")).hexdigest()[:16],
        "source_id": src["id"],
        "source_name": src["name"],
        "source_kind": src.get("kind", "news"),
        "title": title,
        "link": link or "",
        "summary": summary,
        "published": (pub or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat(),
        "cves": sorted({c.upper() for c in CVE_RE.findall(title + " " + summary)}),
        "cvss": None,
        "declared_severity": None,
        "in_kev": False,
    }
    if extra:
        it.update(extra)
    m = CVSS_RE.search(title + " " + summary)
    if it["cvss"] is None and m:
        try:
            v = float(m.group(1))
            if 0 <= v <= 10:
                it["cvss"] = v
        except ValueError:
            pass
    return it


# ------------------------------------------------------------------ parsers
def parse_xml_feed(src: dict, raw: bytes) -> list[dict]:
    root = ET.fromstring(raw)
    items = []
    for el in root.iter():
        if local(el.tag) not in ("item", "entry"):
            continue
        f = {"title": "", "link": "", "summary": "", "date": ""}
        for ch in el:
            n = local(ch.tag)
            txt = (ch.text or "").strip()
            if n == "title":
                f["title"] = txt
            elif n == "link":
                href = ch.attrib.get("href")
                rel = ch.attrib.get("rel", "alternate")
                if href and (rel == "alternate" or not f["link"]):
                    f["link"] = href
                elif txt and not f["link"]:
                    f["link"] = txt
            elif n in ("description", "summary", "encoded", "content"):
                body = txt or "".join(ch.itertext())
                if len(body) > len(f["summary"]):
                    f["summary"] = body
            elif n in ("pubdate", "published", "date", "issued") and not f["date"]:
                f["date"] = txt
            elif n in ("updated", "modified") and not f["date"]:
                f["date"] = txt
            elif n == "guid" and not f["link"] and txt.startswith("http"):
                f["link"] = txt
        items.append(make_item(src, f["title"], f["link"], f["summary"], f["date"]))
    return items


def parse_json_feed(src: dict, raw: bytes) -> list[dict]:
    data = json.loads(raw)
    out = []
    for e in data.get("items", []):
        out.append(make_item(src, e.get("title") or e.get("id"),
                             e.get("url") or e.get("external_url"),
                             e.get("content_text") or e.get("summary") or e.get("content_html"),
                             e.get("date_published") or e.get("date_modified")))
    return out


def parse_kev(src: dict, raw: bytes) -> list[dict]:
    data = json.loads(raw)
    out = []
    for v in data.get("vulnerabilities", []):
        title = f"{v.get('cveID')} · {v.get('vendorProject')} {v.get('product')}: {v.get('vulnerabilityName')}"
        summ = (v.get("shortDescription") or "") + " Acción requerida: " + (v.get("requiredAction") or "")
        if v.get("knownRansomwareCampaignUse") == "Known":
            summ += " Usada en campañas de ransomware."
        out.append(make_item(
            src, title,
            f"https://nvd.nist.gov/vuln/detail/{v.get('cveID')}",
            summ, v.get("dateAdded"),
            {"in_kev": True, "declared_severity": "critico"}))
    return out


def nvd_score(cve: dict) -> float | None:
    m = cve.get("metrics", {})
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if m.get(k):
            try:
                return float(m[k][0]["cvssData"]["baseScore"])
            except Exception:
                continue
    return None


def fetch_nvd(src: dict, stack: list[dict], days: int) -> list[dict]:
    """Consulta la API 2.0 de NVD por cada palabra clave del stack."""
    key = os.environ.get("NVD_API_KEY", "")
    pause = 0.8 if key else 6.5  # límites públicos: 5 req/30 s sin clave
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=min(days, 119))
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    terms = []
    for s in stack:
        if s.get("no_nvd") or not s.get("active", True):
            continue
        t = s.get("nvd_keyword") or s["name"].split("(")[0].strip()
        if t and t.lower() not in [x.lower() for x in terms]:
            terms.append(t)
    out = []
    for i, term in enumerate(terms):
        q = urllib.parse.urlencode({
            "keywordSearch": term, "pubStartDate": start.strftime(fmt),
            "pubEndDate": end.strftime(fmt), "resultsPerPage": 200})
        try:
            raw = http_get(f"{src['url']}?{q}", headers={"apiKey": key} if key else None)
            for v in json.loads(raw).get("vulnerabilities", []):
                c = v.get("cve", {})
                desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
                out.append(make_item(src, f"{c.get('id')} · {term}",
                                     f"https://nvd.nist.gov/vuln/detail/{c.get('id')}",
                                     desc, c.get("published"), {"cvss": nvd_score(c)}))
        except Exception as e:  # sigue con el resto de términos
            print(f"[nvd] {term}: {e}")
        if i < len(terms) - 1:
            time.sleep(pause)
    return out


def fetch_broadcom(src: dict) -> list[dict]:
    """API pública (no documentada) del portal de avisos de Broadcom/VMware."""
    body = json.dumps({"pageNumber": 0, "pageSize": 50, "searchVal": "",
                       "segment": src.get("segment", "VC"),
                       "sortInfo": {"column": "", "order": ""}}).encode()
    raw = http_get(src["url"], data=body, headers={
        "accept": "application/json", "content-type": "application/json"})
    data = json.loads(raw)
    lst = (data.get("data") or {}).get("list") or []
    out = []
    for a in lst:
        title = a.get("title") or a.get("notificationTitle") or a.get("name") or a.get("documentId") or "Aviso Broadcom"
        link = a.get("notificationUrl") or a.get("url") or a.get("link") or \
            "https://support.broadcom.com/web/ecx/security-advisory?segment=" + src.get("segment", "VC")
        date = next((a[k] for k in a if "publish" in k.lower() and a[k]), None) or \
            next((a[k] for k in a if "updat" in k.lower() and a[k]), None)
        sev = str(a.get("severity") or "").lower()
        summary = " ".join(str(a.get(k) or "") for k in ("severity", "affectedCve", "supportProducts", "summary"))
        out.append(make_item(src, title, link, summary, str(date) if date else None,
                             {"declared_severity": map_word(sev)}))
    return out


def map_word(w: str) -> str | None:
    w = (w or "").lower()
    if w.startswith(("crit", "crít")):
        return "critico"
    if w in ("high", "important", "alta", "alto", "importante"):
        return "alto"
    if w in ("medium", "moderate", "media", "medio", "moderada"):
        return "medio"
    if w in ("low", "baja", "bajo"):
        return "bajo"
    return None


# ----------------------------------------------------------------- análisis
def kw_regex(words):
    words = [w for w in words if w]
    if not words:
        return None
    return re.compile(r"(?<![\w-])(" + "|".join(re.escape(w) for w in words) + r")(?![\w-])", re.I)


def match_stack(item: dict, stack: list[dict]) -> list[str]:
    text = item["title"] + " " + item["summary"]
    hits = []
    for s in stack:
        if not s.get("active", True):
            continue
        rx = kw_regex(s.get("keywords") or [s["name"]])
        if rx and rx.search(text):
            hits.append(s)
    # Las entradas "genéricas" de un fabricante ceden ante una más específica
    specific_vendors = {s.get("vendor") for s in hits if not s.get("generic")}
    hits = [s for s in hits if not (s.get("generic") and s.get("vendor") in specific_vendors)]
    return [s["id"] for s in hits]


def assign_stack(item: dict, stack: list[dict], src_type: str = "") -> list[str]:
    """Los sitios monitoreados van al nodo "Servicios externos"; el resto de
    fuentes de la organización, al nodo de marca y dominio."""
    by_vendor = lambda v: [s["id"] for s in stack if s.get("vendor") == v and s.get("active", True)]
    if src_type == "site":
        return by_vendor("sites") or by_vendor("org")
    ids = [i for i in match_stack(item, stack) if i not in by_vendor("sites")]
    if not ids and item.get("source_kind") == "org":
        ids = by_vendor("org")
    return ids


def score_severity(item: dict, crit: dict) -> str:
    th = crit.get("cvss", {"critico": 9.0, "alto": 7.0, "medio": 4.0})
    levels = []
    if item.get("in_kev"):
        levels.append("critico")
    if item.get("declared_severity"):
        levels.append(item["declared_severity"])
    if item.get("cvss") is not None:
        v = item["cvss"]
        levels.append("critico" if v >= th["critico"] else "alto" if v >= th["alto"]
                      else "medio" if v >= th["medio"] else "bajo")
    text = (item["title"] + " " + item["summary"]).lower()
    m = re.search(r"(severity|severidad|gravedad|risk|riesgo|impact)\W{0,3}(?:level\W{0,3})?"
                  r"(critical|cr[ií]tic[ao]|high|alt[ao]|important|medium|moderate|medi[ao]|low|baj[ao])", text)
    if m:
        lv = map_word(m.group(2))
        if lv:
            levels.append(lv)
    for lvl in ("critico", "alto", "medio"):
        rx = kw_regex(crit.get("keywords", {}).get(lvl, []))
        if rx and rx.search(text):
            levels.append(lvl)
            break
    if not levels:
        levels.append(crit.get("default_by_kind", {}).get(item.get("source_kind", "news"), "bajo"))
    return max(levels, key=SEV_ORDER.index)


# ------------------------------------------------- fuentes de la organización
def fetch_crtsh(src: dict, crit: dict, days: int) -> list[dict]:
    """Certificate Transparency (crt.sh): certificados nuevos del dominio propio
    y dominios que contienen la marca (posible phishing / suplantación)."""
    domain = crit.get("org_domain", "").lower().strip()
    raw = http_get(src["url"], timeout=60)
    data = json.loads(raw or b"[]")
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    out, seen = [], set()
    for c in data:
        when = parse_date(c.get("entry_timestamp") or c.get("not_before"))
        if not when or when < cutoff:
            continue
        for name in str(c.get("name_value", "")).lower().split("\n"):
            name = name.strip().lstrip("*.")
            if not name or name in seen:
                continue
            seen.add(name)
            own = domain and (name == domain or name.endswith("." + domain))
            link = f"https://crt.sh/?id={c.get('id')}"
            if own:
                out.append(make_item(src, f"Nuevo certificado emitido para {name}", link,
                                     f"Emisor: {c.get('issuer_name')}. Verifica que lo haya solicitado tu equipo.",
                                     when, {"declared_severity": "bajo"}))
            else:
                out.append(make_item(src, f"Posible dominio suplantador de la marca: {name}", link,
                                     f"Certificado emitido para un dominio que contiene la marca y no pertenece a {domain}. "
                                     f"Emisor: {c.get('issuer_name')}. Revisa si es phishing y solicita su baja.",
                                     when, {"declared_severity": "alto"}))
    return out


SITE_METRICS: dict = {}


def fetch_site(src: dict, crit: dict) -> list[dict]:
    """Disponibilidad del sitio y vigencia de su certificado TLS. Solo genera
    alertas cuando hay un problema."""
    import socket
    import ssl
    url = src["url"]
    host = urllib.parse.urlparse(url).hostname
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    out = []
    m = {"url": url, "up": False, "http": None, "ms": None, "cert_days": None, "cert_expiry": None, "error": ""}
    t0 = time.time()
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                r.read(65536)
                code = r.status
        except urllib.error.HTTPError as he:
            code = he.code
        ms = int((time.time() - t0) * 1000)
        m.update(http=code, ms=ms, up=code < 400)
        if code >= 400:
            raise RuntimeError(f"HTTP {code}")
        if ms > 8000:
            out.append(make_item(src, f"{host} responde lento ({ms} ms) · {today}", url,
                                 "El sitio tardó más de 8 segundos en responder.", None,
                                 {"declared_severity": "medio"}))
    except Exception as e:
        m["error"] = str(e)[:200]
        out.append(make_item(src, f"{host} no disponible · {today}", url,
                             f"Error al consultar el sitio: {e}", None, {"declared_severity": "alto"}))
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=15) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                exp = datetime.fromtimestamp(ssl.cert_time_to_seconds(ss.getpeercert()["notAfter"]), timezone.utc)
        left = (exp - datetime.now(timezone.utc)).days
        m.update(cert_days=left, cert_expiry=exp.strftime("%Y-%m-%d"))
        if left <= 30:
            out.append(make_item(src, f"Certificado TLS de {host} vence en {left} días · {today}", url,
                                 f"Vence el {exp:%Y-%m-%d}. Renuévalo antes para evitar caídas o advertencias.",
                                 None, {"declared_severity": "alto" if left <= 14 else "medio"}))
    except Exception as e:
        out.append(make_item(src, f"Problema con el certificado TLS de {host} · {today}", url,
                             f"No se pudo validar el certificado: {e}", None, {"declared_severity": "alto"}))
        m["error"] = (m["error"] + " | TLS: " + str(e))[:300]
    SITE_METRICS[src["id"]] = m
    return out


def resolve_url(url: str, crit: dict) -> str:
    org = crit.get("org_name", "")
    return (url.replace("{domain}", crit.get("org_domain", ""))
               .replace("{org}", urllib.parse.quote(org)))


# ---------------------------------------------------------------- ejecución
def fetch_source(src: dict, stack: list[dict], days: int, crit: dict | None = None) -> list[dict]:
    crit = crit or {}
    src = {**src, "url": resolve_url(src.get("url", ""), crit)}
    t = src.get("type", "rss")
    if t == "crtsh":
        return fetch_crtsh(src, crit, days)
    if t == "site":
        return fetch_site(src, crit)
    if t == "nvd":
        return fetch_nvd(src, stack, days)
    if t == "broadcom":
        return fetch_broadcom(src)
    raw = http_get(src["url"])
    if t == "kev":
        return parse_kev(src, raw)
    if t == "jsonfeed":
        return parse_json_feed(src, raw)
    return parse_xml_feed(src, raw)


def collect(sources, stack, criteria, workers: int = 8):
    """Devuelve (items_analizados, estado_por_fuente)."""
    days = int(criteria.get("window_days", 31))
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    status, items = {}, []
    active = [s for s in sources if s.get("enabled", True)]
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(fetch_source, s, stack, days, criteria): s for s in active}
        for f in as_completed(futs):
            s = futs[f]
            t0 = datetime.now(timezone.utc).isoformat()
            try:
                got = f.result()
                recent = [i for i in got if parse_date(i["published"]) >= cutoff]
                items.extend(recent)
                status[s["id"]] = {"ok": True, "items": len(got), "recent": len(recent),
                                   "error": "", "checked": t0,
                                   "detail": SITE_METRICS.get(s["id"])}
            except Exception as e:
                status[s["id"]] = {"ok": False, "items": 0, "recent": 0,
                                   "error": f"{type(e).__name__}: {e}"[:300], "checked": t0}
    types = {s["id"]: s.get("type", "rss") for s in sources}
    kev_cves = {c for i in items if i.get("in_kev") for c in i["cves"]}
    seen = {}
    for it in items:
        if any(c in kev_cves for c in it["cves"]):
            it["in_kev"] = True
        it["stack_ids"] = assign_stack(it, stack, types.get(it["source_id"], ""))
        it["severity"] = score_severity(it, criteria)
        prev = seen.get(it["id"])
        if not prev or SEV_ORDER.index(it["severity"]) > SEV_ORDER.index(prev["severity"]):
            seen[it["id"]] = it
    return list(seen.values()), status
