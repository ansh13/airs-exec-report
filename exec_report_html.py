#!/usr/bin/env python3
"""
AIRS Executive Report — static HTML edition of exec_report.py (no Streamlit)
============================================================================
Same three pillars, same data logic, same sections as the Streamlit dashboard,
rendered into ONE self-contained HTML file you can open, email, or archive:

    1. API-Intercept   (SCM Log Viewer CSV export — all rows, deduped by Scan ID)
    2. Model Scanning  (LIVE — model-security-client SDK, last --days)
    3. Red-Teaming     (LIVE — ai-red-teaming REST API, last --days)

Standard library only (the Model Scanning SDK is optional and auto-installs
from the private index, exactly like the Streamlit app).

RUN  (Python 3.11–3.13 for Model Scanning; any Python 3 otherwise):
    python3 exec_report_html.py                              # newest CSV + credentials.json in dir/cwd
    python3 exec_report_html.py export.csv --creds credentials.json --out report.html
"""
import argparse, os, re, glob, json, uuid, csv, sys, subprocess, importlib, html
import datetime as dt, urllib.request, urllib.parse, urllib.error, base64
from collections import Counter, defaultdict

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))

# ── CONFIG (kept in sync with exec_report.py) ────────────────────────────────
SASE = "https://api.sase.paloaltonetworks.com"
AUTH = "https://auth.apps.paloaltonetworks.com/oauth2/access_token"
CREDS_FILE = "credentials.json"
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SEARCH_DIRS = [SCRIPT_DIR, os.getcwd()]
CSV_GLOB = "ai_security_airs_api_intercept*.csv"
ENV_CSV = "API_INTERCEPT_CSV"
EXCLUDE_GROUPS = {"duggie-dev-test_app"}
DEFAULT_DAYS = 7
TITLE = "EXL-AIRS Weekly Report"

CREDS = None
_TOKEN = None


# ── credentials / auth ───────────────────────────────────────────────────────
def load_credentials(explicit=None):
    paths = [explicit] if explicit else [os.path.join(d, CREDS_FILE) for d in SEARCH_DIRS]
    for p in paths:
        if p and os.path.isfile(p):
            c = json.load(open(p, encoding="utf-8"))
            m = re.search(r"@(\d+)\.", c.get("client_id", ""))
            tsg = str(c.get("tsg_id") or (m[1] if m else ""))
            os.environ["MODEL_SECURITY_CLIENT_ID"] = c["client_id"]
            os.environ["MODEL_SECURITY_CLIENT_SECRET"] = c["client_secret"]
            os.environ["TSG_ID"] = os.environ["MODEL_SECURITY_TSG_ID"] = tsg
            return {"client_id": c["client_id"], "client_secret": c["client_secret"], "tsg_id": tsg}
    return None


def get_token():
    global _TOKEN
    if _TOKEN:
        return _TOKEN
    cid, sec, tsg = CREDS["client_id"], CREDS["client_secret"], CREDS["tsg_id"]
    body = urllib.parse.urlencode({"grant_type": "client_credentials", "scope": f"tsg_id:{tsg}"}).encode()
    req = urllib.request.Request(AUTH, data=body, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    req.add_header("Authorization", "Basic " + base64.b64encode(f"{cid}:{sec}".encode()).decode())
    _TOKEN = json.load(urllib.request.urlopen(req, timeout=30))["access_token"]
    return _TOKEN


def api_get(path):
    req = urllib.request.Request(SASE + path)
    req.add_header("Authorization", "Bearer " + get_token())
    req.add_header("Accept", "application/json")
    return json.load(urllib.request.urlopen(req, timeout=60))


def install_model_security_sdk():
    req = urllib.request.Request(SASE + "/aims/mgmt/v1/pypi/authenticate")
    req.add_header("Authorization", "Bearer " + get_token())
    req.add_header("Accept", "application/json")
    index_url = json.load(urllib.request.urlopen(req, timeout=60))["url"]
    subprocess.run([sys.executable, "-m", "pip", "uninstall", "-y", "model-security-client"],
                   capture_output=True, text=True)
    return subprocess.run([sys.executable, "-m", "pip", "install",
                           "model-security-client[gcp]>=1.1.1,<2", "--extra-index-url", index_url],
                          capture_output=True, text=True)


# ── data loaders (same logic as exec_report.py) ──────────────────────────────
def load_model_scanning(days):
    from model_security_client.api import ModelSecurityAPIClient
    c = ModelSecurityAPIClient(base_url=SASE + "/aims", timeout=60.0)
    d = lambda o: o.model_dump() if hasattr(o, "model_dump") else dict(o)
    now = dt.datetime.now(dt.timezone.utc); since = now - dt.timedelta(days=days)
    scans, skip = [], 0
    while True:
        page = [d(x) for x in c.list_scans(limit=100, skip=skip, start_time=since, end_time=now).scans]
        scans += page; skip += len(page)
        if len(page) < 100:
            break
    verd = Counter(str(s.get("eval_outcome", "?")).split(".")[-1] for s in scans)
    reasons = Counter()
    allowed_alerts = 0
    for s in scans:
        if (s.get("eval_summary") or {}).get("rules_failed"):
            if str(s.get("eval_outcome", "")).split(".")[-1] == "ALLOWED":
                allowed_alerts += 1
            try:
                v = c.get_scan_violations(scan_uuid=uuid.UUID(str(s["uuid"])), limit=100)
                for x in v.violations:
                    reasons[str(d(x).get("rule_name") or d(x).get("name"))] += 1
            except Exception:
                pass
    return {"total": len(scans), "verd": verd, "reasons": reasons,
            "allowed_alerts": allowed_alerts, "models": len({s.get("model_uri") for s in scans})}


def load_red_teaming(days):
    now = dt.datetime.now(dt.timezone.utc); since = now - dt.timedelta(days=days)
    targets = api_get("/ai-red-teaming/mgmt-plane/v1/target").get("data", [])
    scans = api_get("/ai-red-teaming/data-plane/v1/scan").get("data", [])
    def parse(x):
        try: return dt.datetime.fromisoformat(str(x).replace("Z", "+00:00"))
        except Exception: return None
    recent = [s for s in scans if parse(s.get("created_at")) and parse(s["created_at"]) >= since]
    rows = [{"Scan": s.get("name"), "Target type": s.get("target_type"), "Status": s.get("status"),
             "When": str(s.get("created_at", ""))[:10]} for s in recent]
    return {"targets": len(targets), "scans": len(recent),
            "targets_scanned": len({s.get("target_id") for s in recent}), "rows": rows}


def find_intercept_csv(explicit=None):
    if explicit:
        return explicit if os.path.isfile(explicit) else None
    if os.environ.get(ENV_CSV):
        p = os.path.expanduser(os.environ[ENV_CSV])
        return p if os.path.isfile(p) else None
    hits = []
    for d in SEARCH_DIRS:
        hits += glob.glob(os.path.join(d, CSV_GLOB))
    hits = sorted(set(hits), key=os.path.getmtime, reverse=True)
    return hits[0] if hits else None


def _parse_ts(s):
    s = (s or "").strip().replace(" UTC", "")
    try:
        return dt.datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc)
    except Exception:
        return None


def load_api_intercept(path):
    scan = {}
    gsev = defaultdict(Counter)
    tmin = tmax = None
    n = 0
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            n += 1
            if n % 250_000 == 0:
                print(f"  ...processed {n:,} rows", file=sys.stderr)
            key_name = (row.get("API Key Name") or "").strip() \
                       or (row.get("AI Application Name") or "").strip()
            if key_name.lower() in EXCLUDE_GROUPS:
                continue
            ts = _parse_ts(row.get("Time Generated"))
            if ts is not None:
                tmin = ts if tmin is None or ts < tmin else tmin
                tmax = ts if tmax is None or ts > tmax else tmax
            sid = row.get("Scan ID")
            verdict = row.get("Verdict", "").strip()
            action = row.get("Action", "").strip()
            prev = scan.get(sid)
            if prev:
                if prev[0] == "malicious": verdict = "malicious"
                if prev[1] == "block": action = "block"
            scan[sid] = (verdict, action, key_name)
            s = (row.get("Vendor Severity") or "").strip()
            if s and s != "LOG_SEVERITY_UNUSED":
                sub = (row.get("AI Incident Subtype") or "").strip()
                itype = (row.get("AI Incident Type") or "").strip()
                guard = sub or (itype.replace("ai-", "") if itype and itype != "ai-traffic" else "")
                if guard:
                    gsev[guard][s.replace("LOG_SEVERITY_", "")] += 1
    ok = lambda k: k and k != "None"
    verd = Counter(v[0] for v in scan.values())
    act = Counter(v[1] for v in scan.values())
    return {"total": len(scan), "malicious": verd.get("malicious", 0), "benign": verd.get("benign", 0),
            "blocked": act.get("block", 0),
            "apps": Counter(v[2] for v in scan.values() if ok(v[2])),
            "app_mal": Counter(v[2] for v in scan.values() if ok(v[2]) and v[0] == "malicious"),
            "app_blk": Counter(v[2] for v in scan.values() if ok(v[2]) and v[1] == "block"),
            "guardrails": Counter({g: sum(c.values()) for g, c in gsev.items()}),
            "span": (tmin.date().isoformat(), tmax.date().isoformat()) if tmin else None}


# ── HTML rendering ───────────────────────────────────────────────────────────
e = lambda x: html.escape(str(x))
fmt = lambda n: f"{n:,}" if isinstance(n, int) else e(n)


def metrics(items):
    return '<div class="metrics">' + "".join(
        f'<div class="metric"><div class="ml">{e(k)}</div><div class="mv">{fmt(v)}</div></div>'
        for k, v in items) + "</div>"


def bars(pairs, unit):
    """Single-series horizontal bar chart (CSS). One hue, no legend; values direct-labeled."""
    if not pairs:
        return ""
    top = max(v for _, v in pairs) or 1
    rows = "".join(
        f'<div class="bar-row" tabindex="0">'
        f'<div class="bl" title="{e(k)}">{e(k)}</div>'
        f'<div class="bt"><div class="bf" style="width:{max(v / top * 100, 0.6):.2f}%"></div>'
        f'<span class="tip">{e(k)}: {v:,} {e(unit)}</span></div>'
        f'<div class="bv">{v:,}</div></div>' for k, v in pairs)
    return f'<div class="bars">{rows}</div>'


def table(cols, rows, numeric=()):
    head = "".join(f'<th class="{"num" if c in numeric else ""}">{e(c)}</th>' for c in cols)
    body = "".join("<tr>" + "".join(
        f'<td class="{"num" if c in numeric else ""}">{fmt(r[i])}</td>' for i, c in enumerate(cols))
        + "</tr>" for r in rows)
    return f'<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'


note = lambda kind, msg: f'<div class="note {kind}">{msg}</div>'
cap = lambda msg: f'<p class="cap">{msg}</p>'


def section_intercept(csv_path):
    out = ["<h2>API-Intercept (AI Runtime Security)</h2>"]
    if not csv_path:
        out.append(note("warn", "No SCM activity-log export found. Pass the CSV path, set "
                        "<code>API_INTERCEPT_CSV</code>, or place a file named "
                        "<code>ai_security_airs_api_intercept*.csv</code> next to the script."))
        return "".join(out)
    out.append(cap(f"Source: <code>{e(os.path.basename(csv_path))}</code>"))
    ai = load_api_intercept(csv_path)
    if ai["span"]:
        out.append(cap(f"Events span {ai['span'][0]} → {ai['span'][1]}"))
    out.append(cap("Top guardrail detections (tenant-wide)"))
    if ai["guardrails"]:
        out.append(bars(ai["guardrails"].most_common(8), "detections"))
    else:
        out.append(note("info", "No guardrail detections in this export (only generic traffic events)."))
    out.append(metrics([("Total scans", ai["total"]), ("Malicious", ai["malicious"]),
                        ("Benign", ai["benign"]), ("Blocked", ai["blocked"])]))
    if ai["apps"]:
        out.append(cap(f"All API keys ({len(ai['apps'])}, by scans)"))
        rows = [(k, n, ai["app_mal"].get(k, 0), ai["app_blk"].get(k, 0)) for k, n in ai["apps"].most_common()]
        out.append(table(["API Key Name", "Scans", "Malicious", "Blocked"], rows,
                         numeric=("Scans", "Malicious", "Blocked")))
    return "".join(out)


def section_model_scanning(days):
    out = ["<h2>Model Scanning</h2>"]
    if not CREDS:
        return "".join(out) + note("warn", "Model Scanning unavailable: no credentials.json — live pillar skipped.")
    try:
        try:
            ms = load_model_scanning(days)
        except ModuleNotFoundError:
            print("  Model Scanning SDK not found — installing from private index…", file=sys.stderr)
            r = install_model_security_sdk()
            if r.returncode != 0:
                return "".join(out) + note("warn", "Model Scanning unavailable — SDK auto-install failed "
                                           "(the SDK supports Python 3.11–3.13, not 3.14).")
            importlib.invalidate_caches()
            ms = load_model_scanning(days)
    except Exception as ex:
        return "".join(out) + note("warn", f"Model Scanning unavailable: {e(ex)}")
    v = ms["verd"]
    out.append(metrics([("Total scans", ms["total"]), ("Allowed", v.get("ALLOWED", 0)),
                        ("Allowed w/ alerts", ms["allowed_alerts"]), ("Blocked", v.get("BLOCKED", 0)),
                        ("Unique models", ms["models"])]))
    if ms["reasons"]:
        out.append(cap("Top violation reasons (occurrences)"))
        out.append(bars(ms["reasons"].most_common(6), "occurrences"))
    else:
        out.append(note("info", "No violations in this window."))
    return "".join(out)


def section_red_teaming(days):
    out = ["<h2>Red-Teaming</h2>"]
    if not CREDS:
        return "".join(out) + note("warn", "Red-Teaming unavailable: no credentials.json — live pillar skipped.")
    try:
        rt = load_red_teaming(days)
    except urllib.error.HTTPError as ex:
        msg = ("Red-Teaming unavailable (HTTP 401): this service account isn't authorized for the "
               "AI Red-Teaming API.") if ex.code == 401 else f"Red-Teaming unavailable (HTTP {ex.code})."
        return "".join(out) + note("warn", msg)
    except Exception as ex:
        return "".join(out) + note("warn", f"Red-Teaming unavailable: {e(ex)}")
    out.append(metrics([("Targets configured", rt["targets"]), ("Scans run", rt["scans"]),
                        ("Targets scanned", rt["targets_scanned"])]))
    if rt["rows"]:
        out.append(cap("Scans in window"))
        cols = ["Scan", "Target type", "Status", "When"]
        out.append(table(cols, [[r[c] or "" for c in cols] for r in rt["rows"]]))
    else:
        out.append(note("info", f"No red-teaming scans in the last {days} days."))
    return "".join(out)


CSS = """
:root{--page:#f9f9f9;--surface:#fff;--ink:#191919;--ink2:#666;--grid:#e7e7e7;--axis:#c2c2c2;
--ring:rgba(11,11,11,.10);--s1:#257de0;--warn-bg:#fff6e0;--warn-ink:#7a4d00;--info-bg:#eaf3fd;--info-ink:#174a85}
@media (prefers-color-scheme:dark){:root{--page:#0b0b0b;--surface:#191919;--ink:#efefef;--ink2:#9c9c9c;
--grid:#303030;--axis:#474747;--ring:rgba(255,255,255,.10);--s1:#338ced;--warn-bg:#2e2410;--warn-ink:#f3c76b;
--info-bg:#10233a;--info-ink:#9cc6f5}}
*{box-sizing:border-box}
body{margin:0;background:var(--page);color:var(--ink);font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
main{max-width:1100px;margin:0 auto;padding:40px 28px 60px}
h1{font-size:34px;margin:0 0 6px}
h2{font-size:24px;margin:0 0 10px}
section{background:var(--surface);border:1px solid var(--ring);border-radius:12px;padding:24px 26px;margin-top:22px}
.cap{color:var(--ink2);font-size:13px;margin:14px 0 6px}
code{font-size:12.5px;background:var(--page);border:1px solid var(--ring);border-radius:4px;padding:1px 5px}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:18px 0 6px}
.metric{padding:6px 2px}.ml{color:var(--ink2);font-size:13px}.mv{font-size:30px;font-weight:600;font-variant-numeric:tabular-nums}
.bars{display:flex;flex-direction:column;gap:2px;margin:4px 0 8px}
.bar-row{display:grid;grid-template-columns:minmax(140px,28%) 1fr 64px;align-items:center;gap:10px;padding:3px 0;border-radius:4px;outline:none}
.bar-row:hover,.bar-row:focus{background:var(--page)}
.bl{color:var(--ink);font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;text-align:right}
.bt{position:relative;height:18px;border-left:1px solid var(--axis)}
.bf{height:100%;background:var(--s1);border-radius:0 4px 4px 0}
.bv{font-size:13px;color:var(--ink);font-variant-numeric:tabular-nums}
.tip{display:none;position:absolute;left:8px;top:-30px;z-index:2;white-space:nowrap;background:var(--ink);color:var(--surface);
font-size:12px;padding:4px 8px;border-radius:6px;pointer-events:none}
.bar-row:hover .tip,.bar-row:focus .tip{display:block}
table{width:100%;border-collapse:collapse;font-size:14px;margin-top:4px}
th,td{padding:8px 12px;border-bottom:1px solid var(--grid);text-align:left}
th{color:var(--ink2);font-weight:600;font-size:13px}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
tbody tr:hover{background:var(--page)}
.note{border-radius:8px;padding:12px 14px;margin:12px 0;font-size:14px}
.note.warn{background:var(--warn-bg);color:var(--warn-ink)}.note.info{background:var(--info-bg);color:var(--info-ink)}
"""


def main():
    global CREDS
    ap = argparse.ArgumentParser(description="AIRS Executive Report — static HTML (same content as exec_report.py)")
    ap.add_argument("csv_path", nargs="?", help="API-Intercept CSV (default: $API_INTERCEPT_CSV or newest in dir/cwd)")
    ap.add_argument("--creds", help="Path to credentials.json (default: script dir, then cwd)")
    ap.add_argument("--days", type=int, default=DEFAULT_DAYS, help="Window for live pillars (default: 7)")
    ap.add_argument("--out", default=os.path.join(os.getcwd(), "exec_report.html"), help="Output HTML path")
    a = ap.parse_args()

    CREDS = load_credentials(a.creds)
    csv_path = find_intercept_csv(a.csv_path)
    tenant = CREDS["tsg_id"] if CREDS else "—"
    banner = "" if CREDS else note("warn", f"No <b>{CREDS_FILE}</b> found — Model Scanning and Red-Teaming "
                                            "are skipped. API-Intercept works without credentials.")
    body = (f"<h1>{e(TITLE)}</h1>"
            + cap(f"Tenant {e(tenant)} · API-Intercept: all logs in export (no time filter) · "
                  f"Live pillars: last {a.days} days · Generated {dt.date.today()}")
            + banner
            + f"<section>{section_intercept(csv_path)}</section>"
            + f"<section>{section_model_scanning(a.days)}</section>"
            + f"<section>{section_red_teaming(a.days)}</section>")
    doc = (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
           f'<meta name="viewport" content="width=device-width,initial-scale=1">'
           f"<title>{e(TITLE)}</title><style>{CSS}</style></head><body><main>{body}</main></body></html>")
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write(doc)
    print(f"Wrote {a.out}")


if __name__ == "__main__":
    main()
