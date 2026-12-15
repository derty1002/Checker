import sys, traceback
sys.path.insert(0, r'C:\Users\Пользователь\Documents\Проект по умолчанию')
from analyzer.config import Config
from main import analyze_path

if __name__ == '__main__':
    c = Config(); c.jobs = 2; c.use_cache = True
    try:
        r = analyze_path('samples', c)
        print('results', len(r))
    except Exception:
        traceback.print_exc()
