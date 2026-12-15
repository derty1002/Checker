import os, sys, time
sys.path.insert(0, r'C:\Users\Пользователь\Documents\Проект по умолчанию')
from analyzer.config import Config
from main import analyze_file

if __name__ == '__main__':
    folder = sys.argv[1]
    files = sorted(os.path.join(folder, n) for n in os.listdir(folder) if n.lower().endswith('.exe'))
    for path in files:
        t = time.perf_counter()
        result = analyze_file(path, Config())
        elapsed = time.perf_counter() - t
        mods = {name: round(status.duration_ms) for name, status in result.context.module_status.items()}
        print(f"{os.path.basename(path):32s} {os.path.getsize(path)/1048576:6.1f}MB total={elapsed:6.2f}s {mods}")
