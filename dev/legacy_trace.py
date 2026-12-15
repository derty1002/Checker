import sys, traceback
sys.path.insert(0, r'C:\Users\Пользователь\Documents\Проект по умолчанию')
from tests.benchmark import apply_legacy_mode
import analyzer.pe_parser as p
apply_legacy_mode()
data = open(r'C:\test\exefiles\Code.exe','rb').read()
try:
    pe = p.pefile.PE(data=data, fast_load=False)
    print('ok', pe)
except Exception:
    traceback.print_exc()
