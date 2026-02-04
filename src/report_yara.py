 
# src/report_yara.py
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from html import escape
from pathlib import Path
from typing import List, Dict, Tuple, Optional
import os


@dataclass
class YaraHit:
    rule: str
    path: str
    raw: str


def parse_yara_hits(text: str) -> List[YaraHit]:
    """
    Parse common YARA output lines:
      RULE_NAME <whitespace> FILE_PATH
    Some rules can print extra tokens; we keep:
      rule = first token
      path = last token
    """
    hits: List[YaraHit] = []
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        # Skip typical noise if someone accidentally concatenated stderr
        if s.lower().startswith(("warning:", "error:", "could not", "can't open", "timeout")):
            continue

        parts = s.split()
        if len(parts) < 2:
            continue

        rule = parts[0]
        path = parts[-1].strip('"').replace("/", "\\")
        hits.append(YaraHit(rule=rule, path=path, raw=s))
    return hits


def guess_risk(rule_name: str) -> str:
    r = rule_name.lower()
    # Heuristic buckets (edit freely)
    if any(k in r for k in ["ransom", "mimikatz", "cobalt", "meterpreter", "beacon", "loader", "backdoor", "webshell"]):
        return "high"
    if any(k in r for k in ["antivm", "vmdetect", "sandbox", "packer", "obfus", "powershell", "encoded", "dropper"]):
        return "medium"
    return "low"


def render_html(hits: List[YaraHit], title: str, errors_text: str = "") -> str:
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    total = len(hits)
    by_rule = Counter([h.rule for h in hits])
    by_dir = Counter([str(Path(h.path).parent) for h in hits if h.path])

    # group by risk
    risk_count = Counter([guess_risk(h.rule) for h in hits])

    # top tables
    top_rules = by_rule.most_common(25)
    top_dirs = by_dir.most_common(15)

    # detailed: group by rule
    grouped: Dict[str, List[YaraHit]] = defaultdict(list)
    for h in hits:
        grouped[h.rule].append(h)

    # sort rules by risk then count
    def rule_sort_key(item: Tuple[str, List[YaraHit]]) -> Tuple[int, int, str]:
        rule, items = item
        risk = guess_risk(rule)
        order = {"high": 0, "medium": 1, "low": 2}.get(risk, 9)
        return (order, -len(items), rule.lower())

    rules_sorted = sorted(grouped.items(), key=rule_sort_key)

    # errors block (truncate)
    errors_block = ""
    if errors_text.strip():
        lines = errors_text.splitlines()
        head = "\n".join(lines[:80])
        errors_block = f"""
        <div class="panel">
          <h2>YARA Errors / Warnings (truncated)</h2>
          <pre class="pre">{escape(head)}</pre>
          <div class="muted">Tip: Đây là stderr. Một số rule lỗi/timeout là bình thường với rule packs lớn.</div>
        </div>
        """

    # build sections
    sections = []
    for rule, items in rules_sorted:
        risk = guess_risk(rule)
        badge = f'<span class="badge {risk}">{risk.upper()}</span>'
        rows = []
        for i, h in enumerate(items, start=1):
            rows.append(f"""
              <tr>
                <td class="num">{i}</td>
                <td class="mono">{escape(h.path)}</td>
                <td class="mono muted">{escape(h.raw)}</td>
              </tr>
            """)
        sections.append(f"""
        <details class="rule" open>
          <summary>
            <div class="rule-left">
              <span class="rule-name">{escape(rule)}</span> {badge}
            </div>
            <span class="muted">{len(items)} hits</span>
          </summary>
          <div class="table-wrap">
            <table class="tbl">
              <thead>
                <tr><th>#</th><th>File path</th><th>Raw</th></tr>
              </thead>
              <tbody>
                {''.join(rows)}
              </tbody>
            </table>
          </div>
        </details>
        """)

    # cards
    def card(label: str, value: int) -> str:
        return f"""
        <div class="card">
          <div class="card-title">{escape(label)}</div>
          <div class="card-value">{value}</div>
        </div>
        """

    cards = (
        card("Total hits", total)
        + card("High (heuristic)", risk_count.get("high", 0))
        + card("Medium (heuristic)", risk_count.get("medium", 0))
        + card("Low (heuristic)", risk_count.get("low", 0))
        + card("Unique rules", len(by_rule))
    )

    # top rules rows
    rule_rows = []
    for r, c in top_rules:
        rule_rows.append(f"<tr><td class='mono'>{escape(r)}</td><td class='num'>{c}</td><td>{escape(guess_risk(r).upper())}</td></tr>")

    dir_rows = []
    for d, c in top_dirs:
        dir_rows.append(f"<tr><td class='mono'>{escape(d)}</td><td class='num'>{c}</td></tr>")

    html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>{escape(title)}</title>
<style>
  body {{
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Arial;
    margin:0; padding:24px; background:#0b0f14; color:#e6edf3;
  }}
  .container {{ max-width: 1100px; margin: 0 auto; }}
  .header {{ display:flex; justify-content:space-between; align-items:baseline; gap:12px; }}
  .h1 {{ font-size: 22px; font-weight: 800; }}
  .meta {{ color:#9aa4b2; font-size:12px; }}
  .cards {{ display:grid; grid-template-columns: repeat(5, 1fr); gap:10px; margin:14px 0 18px; }}
  .card {{ background:#111827; border:1px solid #1f2937; border-radius:12px; padding:12px; }}
  .card-title {{ color:#9aa4b2; font-size:12px; }}
  .card-value {{ font-size:22px; font-weight:900; margin-top:6px; }}
  .panel {{ background:#0f172a; border:1px solid #1f2937; border-radius:12px; padding:14px; margin-bottom:14px; }}
  .panel h2 {{ margin:0 0 10px; font-size:14px; color:#cbd5e1; }}
  .tbl {{ width:100%; border-collapse:collapse; font-size:12px; }}
  .tbl th, .tbl td {{ border-bottom:1px solid #1f2937; padding:8px; vertical-align:top; }}
  .tbl th {{ text-align:left; color:#cbd5e1; font-weight:800; }}
  .num {{ text-align:right; white-space:nowrap; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
  .muted {{ color:#9aa4b2; }}
  details.rule {{ background:#0b1220; border:1px solid #1f2937; border-radius:12px; padding:10px 12px; margin-bottom:10px; }}
  details > summary {{ cursor:pointer; list-style:none; display:flex; justify-content:space-between; align-items:center; gap:10px; }}
  .rule-left {{ display:flex; align-items:center; gap:10px; }}
  .rule-name {{ font-weight:900; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:999px; border:1px solid #334155; font-size:11px; font-weight:900; }}
  .badge.high {{ background:rgba(239,68,68,.12); border-color:rgba(239,68,68,.35); }}
  .badge.medium {{ background:rgba(245,158,11,.12); border-color:rgba(245,158,11,.35); }}
  .badge.low {{ background:rgba(34,197,94,.12); border-color:rgba(34,197,94,.35); }}
  .table-wrap {{ overflow-x:auto; margin-top:10px; }}
  .pre {{ background:#0b1220; border:1px solid #1f2937; border-radius:10px; padding:10px; overflow:auto; font-size:12px; }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div class="h1">{escape(title)}</div>
    <div class="meta">Generated: {escape(generated_at)} • Total hits: {total}</div>
  </div>

  <div class="cards">{cards}</div>

  <div class="panel">
    <h2>Top Rules</h2>
    <div class="table-wrap">
      <table class="tbl">
        <thead><tr><th>Rule</th><th class="num">Hits</th><th>Risk (heuristic)</th></tr></thead>
        <tbody>
          {''.join(rule_rows) if rule_rows else "<tr><td colspan='3' class='muted'>No hits</td></tr>"}
        </tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <h2>Top Directories</h2>
    <div class="table-wrap">
      <table class="tbl">
        <thead><tr><th>Directory</th><th class="num">Hits</th></tr></thead>
        <tbody>
          {''.join(dir_rows) if dir_rows else "<tr><td colspan='2' class='muted'>No hits</td></tr>"}
        </tbody>
      </table>
    </div>
  </div>

  {errors_block}

  <div class="panel">
    <h2>Details (grouped by rule)</h2>
    {''.join(sections) if sections else "<div class='muted'>No hits</div>"}
  </div>

  <div class="meta">Note: Risk label là heuristic để ưu tiên triage, không phải kết luận malware.</div>
</div>
</body>
</html>
"""
    return html


def main():
    ap = argparse.ArgumentParser(description="Generate HTML report from YARA hits output.")
    ap.add_argument("--hits", "-i", required=True, help="Path to yara_hits.txt")
    ap.add_argument("--errors", "-e", default="", help="Optional: yara_errors.txt (stderr)")
    ap.add_argument("--output", "-o", required=True, help="Output HTML path")
    ap.add_argument("--title", default="YARA Scan Report", help="Report title")
    args = ap.parse_args()

    hits_path = Path(args.hits)
    if not hits_path.exists():
        raise SystemExit(f"[ERROR] hits file not found: {hits_path}")

    hits_text = hits_path.read_text(encoding="utf-8", errors="ignore")
    hits = parse_yara_hits(hits_text)

    errors_text = ""
    if args.errors:
        ep = Path(args.errors)
        if ep.exists():
            errors_text = ep.read_text(encoding="utf-8", errors="ignore")

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    html = render_html(hits, args.title, errors_text=errors_text)
    out_path.write_text(html, encoding="utf-8")

    print(f"[OK] Wrote: {out_path} (hits={len(hits)})")


if __name__ == "__main__":
    main()
