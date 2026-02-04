# src/runner.py
from __future__ import annotations

import argparse
import subprocess
import sys
import webbrowser
from pathlib import Path
from datetime import datetime

def is_frozen() -> bool:
    return getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS")

def get_app_root() -> Path:
    """
    - Khi chạy .py: lấy root = thư mục project (từ file hiện tại)
    - Khi chạy .exe (PyInstaller): lấy root = thư mục chứa .exe (dist)
    """
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[1]  # src/runner.py -> project root

def get_exe_dir() -> Path:
    # Khi chạy exe: sys.executable = ...\dist\ThreatHuntRunner.exe
    # Khi chạy python: sys.executable = ...\python.exe
    # Ta ưu tiên cwd hiện tại nếu user đang đứng đúng thư mục project,
    # còn không thì fallback về thư mục chứa exe.
    try:
        exe_dir = Path(sys.executable).resolve().parent
    except Exception:
        exe_dir = Path.cwd().resolve()
    return exe_dir

def get_base_root(project_arg: str | None) -> Path:
    # Nếu user có truyền --project thì ưu tiên
    if project_arg:
        return Path(project_arg).resolve()

    # Nếu đang chạy dạng PyInstaller exe
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent

    # Chạy python thường
    return Path.cwd().resolve()

def get_app_base_dir() -> Path:
    """
    When running as EXE (PyInstaller), resources are unpacked to sys._MEIPASS.
    When running as .py, base is project root (current working dir).
    """
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)  # type: ignore[attr-defined]
    return Path.cwd()


def run_cmd(cmd: list[str], cwd: Path) -> int:
    print("\n[CMD]", " ".join(cmd))
    p = subprocess.run(cmd, cwd=str(cwd))
    return p.returncode


def ensure_dir(p: Path) -> None:
    p.mkdir(parents=True, exist_ok=True)


def parse_csv_paths(s: str) -> list[Path]:
    parts = [p.strip().strip('"') for p in (s or "").split(",") if p.strip()]
    return [Path(p) for p in parts]


def get_default_project_root() -> Path:
    # Khi build EXE bằng PyInstaller: sys.frozen=True và sys.executable là đường dẫn tới EXE.
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    # Khi chạy python: lấy thư mục hiện tại đang chạy
    return Path(".").resolve()


def call_python_module_main(module_name: str, argv: list[str]) -> int:
    """
    Gọi main() của module report/report_yara trực tiếp (không subprocess).
    - module phải có hàm main()
    - argv là list tham số giống command line (không bao gồm tên file)
    """
    import importlib

    mod = importlib.import_module(module_name)
    if not hasattr(mod, "main"):
        print(f"[ERROR] Module {module_name} has no main()")
        return 99

    old_argv = sys.argv
    try:
        sys.argv = [module_name] + argv
        rc = mod.main()  # nhiều file main() return None → coi như 0
        return 0 if rc is None else int(rc)
    except SystemExit as e:
        # argparse hay raise SystemExit(code)
        code = e.code
        return 0 if code is None else int(code)
    finally:
        sys.argv = old_argv


def main() -> int:
    ap = argparse.ArgumentParser(
        description="ThreatHuntRunner - Hayabusa -> JSONL -> HTML + YARA -> hits/errors -> HTML"
    )

    # project root: default tự động theo exe dir hoặc current dir
    ap.add_argument("--project", default="", help="Project root (default: auto detect)")

    # --- Hayabusa ---
    ap.add_argument("--evtx-dir", default=r".\raw\evtx", help="Folder containing .evtx files")
    ap.add_argument("--hayabusa", default=r".\runtime\hayabusa.exe", help="Path to hayabusa.exe")
    ap.add_argument("--hayabusa-rules", default=r".\rules\hayabusa", help="Path to hayabusa rules folder")
    ap.add_argument("--title", default="ThreatHuntRunner Report", help="Hayabusa HTML report title")

    # --- YARA ---
    ap.add_argument("--yara", default=r".\runtime\yara64.exe", help="Path to yara64.exe")
    ap.add_argument("--yara-rules", default=r".\rules\yara\rules\index.yar", help="Path to index.yar")
    ap.add_argument("--yara-target", default=r"C:\Windows\Temp", help="Single target folder to scan with YARA")
    ap.add_argument(
        "--yara-targets",
        default="",
        help='CSV targets (override --yara-target). Example: "C:\\Windows\\Temp,C:\\Users\\%%USERNAME%%\\Downloads"',
    )
    ap.add_argument("--yara-timeout", type=int, default=60, help="YARA timeout seconds")
    ap.add_argument("--skip-yara", action="store_true", help="Skip YARA scan step")

    # --- Output ---
    ap.add_argument("--out-dir", default=r".\out", help="Output folder")
    ap.add_argument("--no-open", action="store_true", help="Do not open reports automatically")

    args = ap.parse_args()

    base_dir = get_app_base_dir()
    # ==============================
    # Resolve project root (portable)
    # ==============================
    if getattr(sys, "frozen", False):
        # Running as PyInstaller EXE
        root = Path(sys.executable).parent
    else:
        # Running from source
        root = Path(__file__).resolve().parents[1]

    out_dir = (root / args.out_dir).resolve()
    ensure_dir(out_dir)

    # Timestamp (để không bị ghi đè)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")

    # -------------------------
    # 0) Resolve paths
    # -------------------------
    evtx_dir = (root / args.evtx_dir).resolve()
    hayabusa_exe = (root / args.hayabusa).resolve()
    hayabusa_rules_dir = (root / args.hayabusa_rules).resolve()

    yara_exe = (root / args.yara).resolve()
    yara_rules_file = (root / args.yara_rules).resolve()

    yara_targets = parse_csv_paths(args.yara_targets) if args.yara_targets else [Path(args.yara_target)]

    # -------------------------
    # 1) Sanity checks (Hayabusa)
    # -------------------------
    if not hayabusa_exe.exists():
        print(f"[ERROR] hayabusa.exe not found: {hayabusa_exe}")
        return 2
    if not evtx_dir.exists():
        print(f"[ERROR] EVTX directory not found: {evtx_dir}")
        return 2
    if not hayabusa_rules_dir.exists():
        print(f"[ERROR] Hayabusa rules directory not found: {hayabusa_rules_dir}")
        return 2

    evtx_files = list(evtx_dir.glob("*.evtx"))
    if not evtx_files:
        print(f"[ERROR] No .evtx files found in: {evtx_dir}")
        return 3

    # -------------------------
    # 2) Run Hayabusa -> JSONL
    # -------------------------
    jsonl_path = out_dir / f"hayabusa_{ts}.jsonl"
    report_path = out_dir / f"report_{ts}.html"

    hayabusa_cmd = [
        str(hayabusa_exe),
        "json-timeline",
        "--no-wizard",



        "--directory",
        str(evtx_dir),
        "--rules",
        str(hayabusa_rules_dir),
        "--output",
        str(jsonl_path),
    ]

    rc = run_cmd(hayabusa_cmd, cwd=root)
    if rc != 0:
        print(f"[ERROR] Hayabusa failed with exit code: {rc}")
        return rc

    if not jsonl_path.exists():
        print(f"[ERROR] Hayabusa output not found: {jsonl_path}")
        return 4

    print(f"[OK] JSONL generated: {jsonl_path} ({jsonl_path.stat().st_size} bytes)")

    # -------------------------
    # 3) Generate Hayabusa HTML report (IMPORT module, not subprocess)
    # -------------------------
    # src/report.py phải nằm cùng package import path với runner khi build EXE.
    # Nếu file của bạn là src/report.py thì module name là "report".
    rc = call_python_module_main(
        "src.report",
        ["--input", str(jsonl_path), "--output", str(report_path), "--title", args.title],
    )
    if rc != 0:
        print(f"[ERROR] report.py failed with exit code: {rc}")
        return rc

    if not report_path.exists():
        print(f"[ERROR] report.html not generated: {report_path}")
        return 6

    print(f"[OK] Hayabusa report generated: {report_path}")

    # -------------------------
    # 4) Run YARA -> hits/errors (timestamp) + YARA HTML report
    # -------------------------
    yara_report_path = None

    if not args.skip_yara:
        if not yara_exe.exists():
            print(f"[ERROR] yara64.exe not found: {yara_exe}")
            return 7
        if not yara_rules_file.exists():
            print(f"[ERROR] YARA rules file not found: {yara_rules_file}")
            return 7

        yara_cwd = yara_rules_file.parent  # fix include relative paths

        yara_hits = out_dir / f"yara_hits_{ts}.txt"
        yara_errors = out_dir / f"yara_errors_{ts}.txt"
        yara_report_path = out_dir / f"yara_report_{ts}.html"

        yara_cmd = [
            str(yara_exe),
            "-r",
            "-w",
            f"--timeout={args.yara_timeout}",
            str(yara_rules_file),
            *[str(p) for p in yara_targets],
        ]

        print("\n[CMD]", " ".join(yara_cmd))
        print(f"[INFO] YARA cwd (for include): {yara_cwd}")
        print(f"[INFO] YARA targets: {', '.join(str(p) for p in yara_targets)}")

        with yara_hits.open("w", encoding="utf-8", errors="ignore") as out_f, \
             yara_errors.open("w", encoding="utf-8", errors="ignore") as err_f:
            p = subprocess.run(yara_cmd, cwd=str(yara_cwd), stdout=out_f, stderr=err_f)
            yara_rc = p.returncode

        print(
            f"[OK] YARA done (rc={yara_rc}) hits={yara_hits.name} ({yara_hits.stat().st_size} B) "
            f"errors={yara_errors.name} ({yara_errors.stat().st_size} B)"
        )

        # Generate YARA HTML report (IMPORT module)
        rc2 = call_python_module_main(
            "src.report_yara",
            ["--hits", str(yara_hits), "--errors", str(yara_errors), "--output", str(yara_report_path), "--title", "YARA Scan Report"],
        )
        if rc2 != 0:
            print(f"[ERROR] report_yara.py failed with exit code: {rc2}")
        elif yara_report_path.exists():
            print(f"[OK] YARA report generated: {yara_report_path}")

    # -------------------------
    # 5) Open reports
    # -------------------------
    if not args.no_open:
        try:
            webbrowser.open(report_path.as_uri())
            print("[OK] Opened Hayabusa report in browser.")
            if yara_report_path and Path(yara_report_path).exists():
                webbrowser.open(Path(yara_report_path).as_uri())
                print("[OK] Opened YARA report in browser.")
        except Exception as e:
            print(f"[WARN] Could not open reports automatically: {e}")
            print("Open manually:", report_path)
            if yara_report_path:
                print("Open manually:", yara_report_path)

    print("\n[DONE]")
    print("Project root  :", root)
    print("Hayabusa JSONL :", jsonl_path)
    print("Hayabusa HTML  :", report_path)
    if not args.skip_yara:
        print("YARA hits     :", out_dir / f"yara_hits_{ts}.txt")
        print("YARA errors   :", out_dir / f"yara_errors_{ts}.txt")
        if yara_report_path:
            print("YARA HTML     :", yara_report_path)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
