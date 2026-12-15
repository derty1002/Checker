import sys
sys.path.insert(0, r'C:\Users\Пользователь\Documents\Проект по умолчанию')
from tests.benchmark import apply_legacy_mode
from analyzer.config import Config
from main import analyze_file
apply_legacy_mode()
r = analyze_file(r'C:\test\exefiles\Code.exe', Config())
print('verdict', r.verdict.verdict, r.verdict.score)
print('incomplete', r.context.analysis_incomplete)
print('errors', r.context.errors)
print('warnings', r.context.warnings[:5])
print('parse_errors', r.pe.parse_errors)
print('modules', {k:(v.status,v.message) for k,v in r.context.module_status.items()})
