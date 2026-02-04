from __future__ import annotations
import argparse, json, re, csv
from pathlib import Path
from datetime import datetime, timezone

def parse_yara_hits(path: Path) -> list[dict]:
    """
    YARA output typical format:
      <RULE_NAME> <FILE_PATH>
    with possible extra tokens. We'll take first token as rule and last token as path.
    """
    hits = []
    for line in path.read_text(errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("warning:") or line.startswith("error:"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        rule = parts[0]
        fpath = parts[-1]
        # normalize slashes
        fpath_norm = fpath.replace("\\\\", "\\").replace("/", "\\")
        hits.append({"yara_rule": rule, "file_path": fpath_norm, "raw": line})
    return hits

def iter_hayabusa(jsonl_path: Path):
    with jsonl_path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue

def flatten_strings(obj) -> str:
    """Collect all string-ish values for quick substring search."""
    out = []
    if isinstance(obj, dict):
        for v in obj.values():
            out.append(flatten_strings(v))
    elif isinstance(obj, list):
        for v in obj:
            out.append(flatten_strings(v))
    elif isinstance(obj, str):
        out.append(obj)
    return " ".join([x for x in out if x])

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--yara", default=r".\out\yara_hits.txt")
    ap.add_argument("--hayabusa", default=r".\out\hayabusa.jsonl")
    ap.add_argument("--out-jsonl", default=r".\out\correlation.jsonl")
    ap.add_argument("--out-csv", default=r".\out\correlation.csv")
    ap.add_argument("--max-events-per-hit", type=int, default=50)
    args = ap.parse_args()

    yara_path = Path(args.yara)
    hay_path = Path(args.hayabusa)
    out_jsonl = Path(args.out_jsonl)
    out_csv = Path(args.out_csv)

    hits = parse_yara_hits(yara_path)
    if not hits:
        print("[WARN] No YARA hits parsed. Check yara_hits.txt format.")
        return 1

    # Load hayabusa records once (streaming but we need search; for big files, you can index later)
    hay_records = list(iter_hayabusa(hay_path))
    print(f"[OK] Loaded Hayabusa records: {len(hay_records)}")
    print(f"[OK] Loaded YARA hits: {len(hits)}")

    # Correlate by path substring match
    correlations = []
    for hit in hits:
        fp = hit["file_path"]
        fp_lower = fp.lower()

        matched = []
        for r in hay_records:
            blob = flatten_strings(r).lower()
            if fp_lower in blob:
                matched.append(r)
                if len(matched) >= args.max_events_per_hit:
                    break

        correlations.append({
            "yara_rule": hit["yara_rule"],
            "file_path": hit["file_path"],
            "matches": [{
                "Timestamp": m.get("Timestamp"),
                "Level": m.get("Level"),
                "RuleTitle": m.get("RuleTitle"),
                "Channel": m.get("Channel"),
                "EventID": m.get("EventID"),
                "Computer": m.get("Computer"),
                "Details": m.get("Details"),
                "ExtraFieldInfo": m.get("ExtraFieldInfo"),
            } for m in matched]
        })

    # Write JSONL
    out_jsonl.parent.mkdir(parents=True, exist_ok=True)
    with out_jsonl.open("w", encoding="utf-8") as f:
        for c in correlations:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")

    # Write CSV summary (1 row per matched event)
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["yara_rule","file_path","timestamp","level","ruletitle","channel","eventid","computer"])
        for c in correlations:
            if not c["matches"]:
                w.writerow([c["yara_rule"], c["file_path"], "", "", "", "", "", ""])
                continue
            for m in c["matches"]:
                w.writerow([
                    c["yara_rule"], c["file_path"],
                    m.get("Timestamp",""), m.get("Level",""), m.get("RuleTitle",""),
                    m.get("Channel",""), m.get("EventID",""), m.get("Computer","")
                ])

    print("[OK] Wrote:", out_jsonl)
    print("[OK] Wrote:", out_csv)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
