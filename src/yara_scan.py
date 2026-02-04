# Ý nghĩa (để bạn nắm chắc)
# Nó chạy YARA từng file rule.
# Chạy với cwd = rules_root để include kiểu utils/... khỏi bị sai path.
#Rule nào lỗi → ghi vào yara_errors... và chạy tiếp.

# src/yara_scan.py
from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional


@dataclass
class YaraScanConfig:
    yara_exe: Path                      # runtime/yara64.exe
    rules_root: Path                    # rules/yara/rules  (thư mục chứa các rules)
    target_paths: List[Path]            # các folder/file để scan
    timeout_sec: int = 120              # timeout mỗi lần chạy yara
    recursive: bool = True
    suppress_warnings: bool = True
    # Best-effort: loại bỏ thư mục hay lỗi/trùng rule nếu muốn
    exclude_rule_dirs: tuple[str, ...] = ("webshells", ".git", "__pycache__",)


def collect_rule_files(rules_root: Path, exclude_dirs: tuple[str, ...]) -> List[Path]:
    """
    Thu thập toàn bộ *.yar/*.yara trong rules_root, bỏ qua các thư mục exclude.
    """
    out: List[Path] = []
    for p in rules_root.rglob("*"):
        if p.is_dir():
            continue
        if p.suffix.lower() not in (".yar", ".yara"):
            continue

        # Exclude directories by path part
        parts_lower = [x.lower() for x in p.parts]
        if any(ex.lower() in parts_lower for ex in exclude_dirs):
            continue

        out.append(p)

    # sort for stable behavior
    out.sort(key=lambda x: str(x).lower())
    return out


def run_yara_one_rule(
    cfg: YaraScanConfig,
    rule_file: Path,
    hits_fh,
    errors_fh,
) -> int:
    """
    Chạy YARA với 1 rule file, scan tất cả target_paths.
    - hits -> stdout
    - errors/warnings -> stderr
    Return code: giữ nguyên từ yara.exe
    """
    cmd = [str(cfg.yara_exe)]
    if cfg.recursive:
        cmd.append("-r")
    if cfg.suppress_warnings:
        cmd.append("-w")
    cmd.append(f"--timeout={cfg.timeout_sec}")

    # IMPORTANT:
    # Khi rule có include "utils/..." thì chạy với cwd = rules_root để include resolve đúng.
    # Do đó: rule_file nên truyền tương đối so với rules_root.
    try:
        rule_rel = rule_file.relative_to(cfg.rules_root)
        cmd.append(str(rule_rel))
    except ValueError:
        cmd.append(str(rule_file))

    # add targets
    for t in cfg.target_paths:
        cmd.append(str(t))

    # Run
    p = subprocess.run(
        cmd,
        cwd=str(cfg.rules_root),
        stdout=hits_fh,
        stderr=errors_fh,
        text=True,
    )
    return p.returncode


def scan_best_effort(
    cfg: YaraScanConfig,
    hits_path: Path,
    errors_path: Path,
    max_rules: Optional[int] = None,
) -> None:
    """
    Best-effort scan:
    - Duyệt từng rule file, chạy YARA scan target(s)
    - Rule nào lỗi thì ghi errors và tiếp tục
    """
    rules = collect_rule_files(cfg.rules_root, cfg.exclude_rule_dirs)

    if max_rules is not None:
        rules = rules[:max_rules]

    hits_path.parent.mkdir(parents=True, exist_ok=True)
    errors_path.parent.mkdir(parents=True, exist_ok=True)

    with hits_path.open("w", encoding="utf-8", errors="ignore") as hits_fh, \
         errors_path.open("w", encoding="utf-8", errors="ignore") as errors_fh:

        errors_fh.write(f"[INFO] rules_root={cfg.rules_root}\n")
        errors_fh.write(f"[INFO] targets={', '.join(str(x) for x in cfg.target_paths)}\n")
        errors_fh.write(f"[INFO] total_rule_files={len(rules)}\n\n")

        for idx, rule_file in enumerate(rules, start=1):
            errors_fh.write(f"\n[RUN] ({idx}/{len(rules)}) {rule_file}\n")
            rc = run_yara_one_rule(cfg, rule_file, hits_fh, errors_fh)

            # YARA returncode:
            # 0 = no matches
            # 1 = matches found (nhiều build)
            # 2 = error (compile/include/access/timeout...)
            # Ta không dừng nếu rc=2, vì best-effort.
            errors_fh.write(f"[RC] {rc}\n")
