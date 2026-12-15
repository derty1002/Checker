import ctypes, sys, time
from ctypes import wintypes
sys.path.insert(0, r'C:\Users\Пользователь\Documents\Проект по умолчанию')
from analyzer.config import Config
from main import analyze_path

class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ('cb', wintypes.DWORD),
        ('PageFaultCount', wintypes.DWORD),
        ('PeakWorkingSetSize', ctypes.c_size_t),
        ('WorkingSetSize', ctypes.c_size_t),
        ('QuotaPeakPagedPoolUsage', ctypes.c_size_t),
        ('QuotaPagedPoolUsage', ctypes.c_size_t),
        ('QuotaPeakNonPagedPoolUsage', ctypes.c_size_t),
        ('QuotaNonPagedPoolUsage', ctypes.c_size_t),
        ('PagefileUsage', ctypes.c_size_t),
        ('PeakPagefileUsage', ctypes.c_size_t),
    ]

psapi = ctypes.WinDLL('psapi.dll')
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
kernel32.GetCurrentProcess.restype = wintypes.HANDLE
psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS), wintypes.DWORD]
psapi.GetProcessMemoryInfo.restype = wintypes.BOOL

def peak_mb():
    counters = PROCESS_MEMORY_COUNTERS()
    counters.cb = ctypes.sizeof(counters)
    ok = psapi.GetProcessMemoryInfo(kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb)
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    return counters.PeakWorkingSetSize / (1024*1024)

if __name__ == '__main__':
    target = sys.argv[1]
    jobs = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    c = Config(); c.jobs = jobs; c.use_cache = False; c.progress = False
    t = time.perf_counter()
    results = analyze_path(target, c)
    elapsed = time.perf_counter() - t
    print(f'target={target} jobs={jobs} files={len(results)} elapsed_s={elapsed:.2f} peak_mb={peak_mb():.1f}')
