# src/report.py
from __future__ import annotations

import argparse
import json
import os
import re
from json import JSONDecoder
from typing import Iterator
from dataclasses import dataclass
from datetime import datetime
from html import escape
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4, "info": 4, "unknown": 9}
SEVERITY_LABELS = ["critical", "high", "medium", "low", "informational"]


SUSPICIOUS_PATH_PATTERNS = [
    r"\\Users\\[^\\]+\\AppData\\",
    r"\\Windows\\Temp\\",
    r"\\Temp\\",
    r"\\ProgramData\\",
    r"\\Public\\",
    r"\\AppData\\Local\\Temp\\",
    r"\\AppData\\Roaming\\",
]
SUSPICIOUS_PATH_RE = re.compile("|".join(SUSPICIOUS_PATH_PATTERNS), re.IGNORECASE)

BENIGN_PATH_PATTERNS = [
    r"\\Windows\\System32\\",
    r"\\Windows\\SysWOW64\\",
    r"\\Windows\\WinSxS\\",
    r"\\System32\\DriverStore\\FileRepository\\",
]
BENIGN_PATH_RE = re.compile("|".join(BENIGN_PATH_PATTERNS), re.IGNORECASE)


def parse_timestamp(ts: str) -> Optional[datetime]:
    # Examples: "2025-12-13 18:01:54.134 +07:00"
    if not ts:
        return None
    try:
        # normalize "YYYY-MM-DD HH:MM:SS.mmm +07:00"
        # datetime.fromisoformat accepts "YYYY-MM-DD HH:MM:SS.mmm+07:00" or with space before offset
        # Replace " " before offset if needed
        ts2 = ts.replace(" +", "+").replace(" -", "-")
        return datetime.fromisoformat(ts2)
    except Exception:
        return None


def safe_get(d: Dict[str, Any], *keys: str, default=None):
    cur: Any = d
    for k in keys:
        if not isinstance(cur, dict) or k not in cur:
            return default
        cur = cur[k]
    return cur


def is_suspicious_path(path: str) -> bool:
    if not path:
        return False
    # If benign known system locations, de-prioritize
    if BENIGN_PATH_RE.search(path):
        return False
    return bool(SUSPICIOUS_PATH_RE.search(path))


@dataclass
class Finding:
    timestamp_raw: str
    timestamp_dt: Optional[datetime]
    rule_title: str
    level: str
    computer: str
    channel: str
    event_id: Optional[int]
    record_id: Optional[int]
    rule_id: str
    details: Dict[str, Any]
    extra: Dict[str, Any]
    raw: Dict[str, Any]

    @property
    def sort_key(self) -> Tuple[int, str, int]:
        sev = SEVERITY_ORDER.get(self.level.lower(), 9)
        # newest first if timestamp known
        ts = int(self.timestamp_dt.timestamp()) if self.timestamp_dt else 0
        return (sev, self.rule_title.lower(), -ts)


def _iter_json_objects_from_text(text: str) -> "Iterator[Dict[str, Any]]":
    """
    Robust parser:
    - Supports JSONL (one JSON object per line)
    - Supports multi-line JSON objects (pretty-printed)
    - Supports concatenated objects optionally separated by commas/newlines
    - Supports a JSON array of objects
    """
    dec = JSONDecoder()
    s = text.lstrip()
    if not s:
        return iter(())

    # Case 1: whole file is a JSON array
    if s[0] == "[":
        try:
            arr = json.loads(s)
            if isinstance(arr, list):
                for x in arr:
                    if isinstance(x, dict):
                        yield x
            return
        except Exception:
            # fall back to streaming decode
            pass

    # Case 2: stream of objects (possibly with commas)
    i = 0
    n = len(text)
    while i < n:
        # skip whitespace
        while i < n and text[i].isspace():
            i += 1
        if i >= n:
            break

        # skip commas between objects
        if text[i] == ",":
            i += 1
            continue

        try:
            obj, end = dec.raw_decode(text, i)
            i = end
            if isinstance(obj, dict):
                yield obj
        except Exception:
            # If raw_decode fails, move forward a bit to avoid infinite loop
            i += 1



def load_findings(jsonl_path: Path) -> List[Finding]:
    findings: List[Finding] = []
    if not jsonl_path.exists():
        raise FileNotFoundError(f"Input file not found: {jsonl_path}")

    text = jsonl_path.read_text(encoding="utf-8", errors="replace")

    for obj in _iter_json_objects_from_text(text):
        ts_raw = str(obj.get("Timestamp", "") or "")
        ts_dt = parse_timestamp(ts_raw)

        rule_title = str(obj.get("RuleTitle", "") or "Unknown Rule")
        level = str(obj.get("Level", "") or "unknown").lower()
        computer = str(obj.get("Computer", "") or "")
        channel = str(obj.get("Channel", "") or "")

        event_id = obj.get("EventID", None)
        record_id = obj.get("RecordID", None)
        rule_id = str(obj.get("RuleID", "") or "")

        details = obj.get("Details", {}) if isinstance(obj.get("Details", {}), dict) else {}
        extra = obj.get("ExtraFieldInfo", {}) if isinstance(obj.get("ExtraFieldInfo", {}), dict) else {}

        findings.append(
            Finding(
                timestamp_raw=ts_raw,
                timestamp_dt=ts_dt,
                rule_title=rule_title,
                level=level,
                computer=computer,
                channel=channel,
                event_id=event_id if isinstance(event_id, int) else None,
                record_id=record_id if isinstance(record_id, int) else None,
                rule_id=rule_id,
                details=details,
                extra=extra,
                raw=obj,
            )
        )

    return findings




def summarize(findings: List[Finding]) -> Dict[str, Any]:
    by_level = {lvl: 0 for lvl in SEVERITY_LABELS}
    by_rule: Dict[str, Dict[str, Any]] = {}

    for fd in findings:
        lvl = fd.level if fd.level in by_level else "informational" if fd.level in ("info",) else "unknown"
        if lvl in by_level:
            by_level[lvl] += 1

        r = by_rule.setdefault(fd.rule_title, {"total": 0, "levels": {l: 0 for l in SEVERITY_LABELS}})
        r["total"] += 1
        if lvl in r["levels"]:
            r["levels"][lvl] += 1

    # Sort rules by severity then count
    def rule_sort_key(item):
        title, data = item
        # worst severity present
        worst = 9
        for lvl in SEVERITY_LABELS:
            if data["levels"].get(lvl, 0) > 0:
                worst = min(worst, SEVERITY_ORDER[lvl])
        return (worst, -data["total"], title.lower())

    rules_sorted = sorted(by_rule.items(), key=rule_sort_key)
    return {"by_level": by_level, "by_rule_sorted": rules_sorted, "total": len(findings)}


def render_html(findings: List[Finding], title: str) -> str:
    s = summarize(findings)

    # Group findings per rule title
    grouped: Dict[str, List[Finding]] = {}
    for fd in findings:
        grouped.setdefault(fd.rule_title, []).append(fd)

    # Sort each group: severity then time desc
    for k in grouped:
        grouped[k].sort(key=lambda x: x.sort_key)

    # Render helpers
    def badge(level: str) -> str:
        lvl = level.lower()
        cls = f"sev sev-{escape(lvl)}"
        return f'<span class="{cls}">{escape(lvl)}</span>'

    def kv_table(d: Dict[str, Any]) -> str:
        if not d:
            return '<div class="muted">n/a</div>'
        rows = []
        for k, v in d.items():
            rows.append(
                "<tr>"
                f"<td class='k'>{escape(str(k))}</td>"
                f"<td class='v'>{escape(str(v))}</td>"
                "</tr>"
            )
        return "<table class='kv'>" + "".join(rows) + "</table>"

    # Summary HTML
    level_cards = []
    for lvl in SEVERITY_LABELS:
        level_cards.append(
            f"""
            <div class="card">
              <div class="card-title">{escape(lvl.title())}</div>
              <div class="card-value">{s["by_level"].get(lvl, 0)}</div>
            </div>
            """
        )

    # Top rules table
    top_rows = []
    for rule_title, data in s["by_rule_sorted"][:20]:
        lvls = data["levels"]
        top_rows.append(
            "<tr>"
            f"<td class='rule'>{escape(rule_title)}</td>"
            f"<td class='num'>{lvls.get('critical',0)}</td>"
            f"<td class='num'>{lvls.get('high',0)}</td>"
            f"<td class='num'>{lvls.get('medium',0)}</td>"
            f"<td class='num'>{lvls.get('low',0)}</td>"
            f"<td class='num'>{lvls.get('informational',0)}</td>"
            f"<td class='num total'>{data['total']}</td>"
            "</tr>"
        )

    # Detailed sections per rule
    sections = []
    # Keep order like summary sorted
    for rule_title, _data in s["by_rule_sorted"]:
        items = grouped.get(rule_title, [])
        if not items:
            continue

        # A short "notes" based on known fields (service path etc.)
        notes = ""
        if rule_title.lower().startswith("suspicious service path"):
            notes = (
                "<div class='hint'>Tip: EventID 7045 thường là Service Install. "
                "Ưu tiên kiểm tra <b>Details.Path</b> (Temp/AppData/Users/ProgramData) và chữ ký số vendor.</div>"
            )

        rows = []
        for i, fd in enumerate(items, start=1):
            svc = str(fd.details.get("Svc", "") or "")
            path = str(fd.details.get("Path", "") or "")
            suspicious = is_suspicious_path(path)
            path_cls = "path suspicious" if suspicious else "path"

            rows.append(
                f"""
                <tr>
                  <td class="num">{i}</td>
                  <td class="ts">{escape(fd.timestamp_raw)}</td>
                  <td>{badge(fd.level)}</td>
                  <td class="mono">{escape(fd.computer)}</td>
                  <td class="mono">{escape(fd.channel)}</td>
                  <td class="num mono">{escape(str(fd.event_id) if fd.event_id is not None else "")}</td>
                  <td class="num mono">{escape(str(fd.record_id) if fd.record_id is not None else "")}</td>
                  <td>{escape(svc)}</td>
                  <td class="{path_cls} mono">{escape(path)}</td>
                  <td class="mono">{escape(fd.rule_id)}</td>
                </tr>
                <tr class="details-row">
                  <td colspan="10">
                    <div class="details-grid">
                      <div>
                        <div class="subhead">Details</div>
                        {kv_table(fd.details)}
                      </div>
                      <div>
                        <div class="subhead">ExtraFieldInfo</div>
                        {kv_table(fd.extra)}
                      </div>
                    </div>
                  </td>
                </tr>
                """
            )

        sections.append(
            f"""
            <details class="rule-block" open>
              <summary>
                <span class="rule-title">{escape(rule_title)}</span>
                <span class="muted">({len(items)} hits)</span>
              </summary>
              {notes}
              <div class="table-wrap">
                <table class="tbl">
                  <thead>
                    <tr>
                      <th>#</th>
                      <th>Timestamp</th>
                      <th>Level</th>
                      <th>Computer</th>
                      <th>Channel</th>
                      <th>EventID</th>
                      <th>RecordID</th>
                      <th>Service</th>
                      <th>Path</th>
                      <th>RuleID</th>
                    </tr>
                  </thead>
                  <tbody>
                    {''.join(rows)}
                  </tbody>
                </table>
              </div>
            </details>
            """
        )

    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Simple, self-contained HTML
    html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{escape(title)}</title>
  <style>
    body {{
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Arial;
      margin: 0; padding: 24px;
      background: #0b0f14; color: #e6edf3;
    }}
    a {{ color: #7dd3fc; }}
    .container {{ max-width: 1200px; margin: 0 auto; }}
    .header {{
      display: flex; gap: 12px; align-items: baseline; justify-content: space-between;
      margin-bottom: 16px;
    }}
    .h1 {{ font-size: 22px; font-weight: 700; }}
    .meta {{ color: #9aa4b2; font-size: 12px; }}
    .cards {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin: 14px 0 20px; }}
    .card {{
      background: #111827; border: 1px solid #1f2937; border-radius: 12px; padding: 12px;
    }}
    .card-title {{ color: #9aa4b2; font-size: 12px; }}
    .card-value {{ font-size: 22px; font-weight: 800; margin-top: 6px; }}
    .panel {{
      background: #0f172a; border: 1px solid #1f2937; border-radius: 12px; padding: 14px;
      margin-bottom: 18px;
    }}
    .panel h2 {{ font-size: 14px; margin: 0 0 10px; color: #cbd5e1; }}
    .tbl {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
    .tbl th, .tbl td {{ border-bottom: 1px solid #1f2937; padding: 8px; vertical-align: top; }}
    .tbl th {{ text-align: left; color: #cbd5e1; font-weight: 700; }}
    .num {{ text-align: right; white-space: nowrap; }}
    .total {{ font-weight: 800; }}
    .rule {{ font-weight: 700; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
    .muted {{ color: #9aa4b2; }}
    .sev {{
      display: inline-block; padding: 2px 8px; border-radius: 999px;
      border: 1px solid #334155; font-weight: 700; font-size: 11px;
      text-transform: uppercase;
    }}
    .sev-critical {{ background: rgba(239, 68, 68, .12); border-color: rgba(239, 68, 68, .35); }}
    .sev-high {{ background: rgba(245, 158, 11, .12); border-color: rgba(245, 158, 11, .35); }}
    .sev-medium {{ background: rgba(59, 130, 246, .12); border-color: rgba(59, 130, 246, .35); }}
    .sev-low {{ background: rgba(34, 197, 94, .12); border-color: rgba(34, 197, 94, .35); }}
    .sev-informational, .sev-info {{ background: rgba(148, 163, 184, .12); border-color: rgba(148, 163, 184, .35); }}
    details.rule-block {{
      background: #0b1220; border: 1px solid #1f2937; border-radius: 12px;
      padding: 10px 12px; margin-bottom: 12px;
    }}
    details > summary {{
      cursor: pointer; list-style: none; display: flex; gap: 10px; align-items: center;
      justify-content: space-between;
      font-weight: 800; color: #e2e8f0;
    }}
    .rule-title {{ font-size: 13px; }}
    .table-wrap {{ overflow-x: auto; margin-top: 10px; }}
    .details-row td {{ background: #0a1020; }}
    .details-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }}
    .subhead {{ font-weight: 800; margin: 2px 0 8px; color: #cbd5e1; }}
    table.kv {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
    table.kv td {{ border-bottom: 1px solid #1f2937; padding: 6px; }}
    table.kv td.k {{ width: 34%; color: #9aa4b2; }}
    .hint {{
      margin-top: 10px; padding: 10px 12px; border-radius: 10px;
      border: 1px solid #334155; background: rgba(148, 163, 184, .08);
      color: #cbd5e1; font-size: 12px;
    }}
    .path.suspicious {{
      border-left: 3px solid rgba(239, 68, 68, .7);
      padding-left: 8px;
    }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div class="h1">{escape(title)}</div>
      <div class="meta">Generated: {escape(generated_at)} • Total findings: {s["total"]}</div>
    </div>

    <div class="cards">
      {''.join(level_cards)}
    </div>

    <div class="panel">
      <h2>Top Rules (by severity & count)</h2>
      <div class="table-wrap">
        <table class="tbl">
          <thead>
            <tr>
              <th>RuleTitle</th>
              <th class="num">Critical</th>
              <th class="num">High</th>
              <th class="num">Medium</th>
              <th class="num">Low</th>
              <th class="num">Info</th>
              <th class="num">Total</th>
            </tr>
          </thead>
          <tbody>
            {''.join(top_rows) if top_rows else "<tr><td colspan='7' class='muted'>No findings</td></tr>"}
          </tbody>
        </table>
      </div>
    </div>

    {''.join(sections) if sections else "<div class='panel'><h2>Details</h2><div class='muted'>No findings</div></div>"}

    <div class="meta" style="margin-top:16px;">
      Tip: Path highlight chỉ là heuristic (Temp/AppData/Users/ProgramData). DriverStore/System32 thường benign.
    </div>
  </div>
</body>
</html>
"""
    return html


def main():
    ap = argparse.ArgumentParser(description="Generate HTML report from Hayabusa JSONL output.")
    ap.add_argument("--input", "-i", required=True, help="Path to hayabusa JSONL file (e.g., out/hayabusa.jsonl)")
    ap.add_argument("--output", "-o", required=True, help="Path to output HTML (e.g., out/report.html)")
    ap.add_argument("--title", default="Threat Hunt Report (Hayabusa)", help="Report title")
    args = ap.parse_args()

    in_path = Path(args.input)
    out_path = Path(args.output)

    out_path.parent.mkdir(parents=True, exist_ok=True)

    findings = load_findings(in_path)

    # Sort overall by severity then rule then time desc
    findings.sort(key=lambda x: x.sort_key)

    html = render_html(findings, args.title)
    out_path.write_text(html, encoding="utf-8")

    print(f"[OK] Wrote report: {out_path} (findings={len(findings)})")


if __name__ == "__main__":
    main()
