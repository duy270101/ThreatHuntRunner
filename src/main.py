from pathlib import Path
import os
from .utils import now_stamp, ensure_dir, write_json, zip_folder
from .runner import export_evtx, run_hayabusa, run_yara, collect_triage
from .report import render_report, safe_load_jsonl

def main():
    base = Path(r"C:\ThreatHunt")
    stamp = now_stamp()
    hostname = os.environ.get("COMPUTERNAME", "HOST")
    case_dir = ensure_dir(base / f"CASE-{hostname}-{stamp}")

    raw_dir = ensure_dir(case_dir / "raw")
    out_dir = ensure_dir(case_dir / "out")
    triage_dir = ensure_dir(raw_dir / "triage")
    evtx_dir = ensure_dir(raw_dir / "evtx")

    root = Path(__file__).resolve().parents[1]
    runtime_dir = root / "runtime"
    rules_sigma = root / "rules" / "sigma"
    rules_yara  = root / "rules" / "yara" / "rules.yar"  # bạn đổi theo file rule chính
    template = root / "templates" / "report.html"

    # 1) Collect triage
    triage_res = collect_triage(triage_dir)

    # 2) Export EVTX
    evtx_res = export_evtx(evtx_dir)

    # 3) Run Hayabusa (if evtx exported)
    hayabusa_res = run_hayabusa(runtime_dir, rules_sigma, evtx_dir, out_dir)

    # 4) Run YARA
    scan_paths = [
        Path(r"C:\Windows\Temp"),
        Path(r"C:\ProgramData"),
        Path(os.environ.get("TEMP", r"C:\Windows\Temp")),
        Path(os.environ.get("USERPROFILE", r"C:\Users\Public")) / "Downloads",
    ]
    yara_res = run_yara(runtime_dir, rules_yara, scan_paths, out_dir)

    # 5) Build report context
    hayabusa_items = safe_load_jsonl(Path(hayabusa_res["output"])) if hayabusa_res.get("output") else []
    yara_items = safe_load_jsonl(Path(yara_res["output"])) if yara_res.get("output") else []

    context = {
        "hostname": hostname,
        "stamp": stamp,
        "evtx": evtx_res,
        "hayabusa_count": len(hayabusa_items),
        "yara_count": len(yara_items),
        "yara_top": yara_items[:50],
    }

    report_html = case_dir / "report.html"
    render_report(template, report_html, context)

    # 6) Save summary + zip
    summary = {
        "case": str(case_dir),
        "triage": triage_res,
        "evtx": evtx_res,
        "hayabusa": hayabusa_res,
        "yara": yara_res
    }
    write_json(case_dir / "summary.json", summary)

    out_zip = base / f"{case_dir.name}.zip"
    zip_folder(case_dir, out_zip)

if __name__ == "__main__":
    main()
