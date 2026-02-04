from pathlib import Path

# Project root = thư mục bạn đang đứng khi chạy lệnh (ThreatHuntRunner)
PROJECT_ROOT = Path(".").resolve()

# Folder chứa yara rules
RULES_ROOT = PROJECT_ROOT / "rules" / "yara"

# Output include bundle
OUTPUT_FILE = RULES_ROOT / "all_rules.yar"

EXCLUDE_DIRS = {"webshells", ".git", "__pycache__"}

def should_exclude(path: Path) -> bool:
    return any(part.lower() in EXCLUDE_DIRS for part in path.parts)

def main():
    yar_files = []
    for ext in ("*.yar", "*.yara"):
        for p in RULES_ROOT.rglob(ext):
            if should_exclude(p):
                continue
            yar_files.append(p)

    print(f"[+] Found {len(yar_files)} YARA rule files")

    with OUTPUT_FILE.open("w", encoding="utf-8") as f:
        f.write("// Auto-generated YARA rules bundle\n")
        f.write("// Excluded: webshells (duplicated identifiers)\n\n")

        for p in sorted(yar_files):
            # Quan trọng: include path phải tính từ project root
            rel = p.relative_to(PROJECT_ROOT).as_posix()
            f.write(f'include "{rel}"\n')

    print(f"[OK] Generated: {OUTPUT_FILE}")

if __name__ == "__main__":
    main()
