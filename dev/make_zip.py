from pathlib import Path
import zipfile

root = Path(r"C:\Users\Пользователь\Documents\Проект по умолчанию")
out = Path(r"C:\test\holycheck-detector-src.zip")
files = [
    root / "main.py",
    root / "README.md",
    root / "requirements.txt",
    root / "make_corpus.py",
    root / "holycheck-detector.spec",
]
for directory in ("analyzer", "detection", "reports", "signatures", "tests"):
    for path in sorted((root / directory).glob("*")):
        if (
            path.is_file()
            and path.suffix in {".py", ".json"}
            and path.name != "metrics_report.json"
        ):
            files.append(path)

with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for path in files:
        zf.write(path, path.relative_to(root).as_posix())
print(out)
print("entries", len(files))
for path in files:
    print(path.relative_to(root).as_posix())
