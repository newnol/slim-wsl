"""Run from WSL2: python3 benchmark.py Core=path.wsl Debian=path.wsl Ubuntu=path.wsl"""
import os, statistics, subprocess, sys, tempfile, time, uuid
from pathlib import Path

wsl = '/mnt/c/Windows/System32/wsl.exe'

def win(path):
    return subprocess.check_output(['wslpath','-w',str(path.resolve())],text=True).strip()

def measure(image):
    name = 'SlimBench-' + uuid.uuid4().hex[:12]
    def run(*args):
        return subprocess.check_output([wsl,*args],timeout=180)
    def guest(*args):
        return run('-d',name,'--cd','/','-u','root','--exec',*args).decode().strip()
    temp = run_temp()
    with tempfile.TemporaryDirectory(dir=temp) as folder:
        run('--import',name,win(Path(folder)),win(image),'--version','2')
        try:
            guest('/bin/true')
            time.sleep(6)
            cold, warm, mem = [], [], []
            for _ in range(5):
                run('--terminate',name)
                time.sleep(3)
                for samples in (cold,warm):
                    start = time.perf_counter()
                    guest('/bin/true')
                    samples.append(round((time.perf_counter()-start)*1000))
                time.sleep(4)
                mem.append(round(int(guest('sh','-c', '''awk '/^Pss:/{s+=$2} END{print s}' /proc/[0-9]*/smaps_rollup 2>/dev/null || :'''))/1024,1))
            disk = int(guest('du','-sx','-B1','/').split()[0])/2**20
            print(image.name, 'MiB', round(image.stat().st_size/2**20,1),round(disk,1),'PSS, restart, warm:',mem,cold,warm,'medians:',*[statistics.median(x) for x in (mem,cold,warm)],flush=True)
        finally:
            run('--unregister',name)

def run_temp():
    temp=subprocess.check_output(['/mnt/c/Windows/System32/cmd.exe','/d','/c','echo %TEMP%'],cwd='/mnt/c',text=True).strip()
    return subprocess.check_output(['wslpath','-u',temp],text=True).strip()

if __name__ == '__main__':
    for arg in sys.argv[1:]:
        measure(Path(arg.split('=',1)[-1]))
