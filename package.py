import io, os, struct, tarfile, time, hashlib, re
from pathlib import Path

# An original 32px terminal glyph, BGRA bottom-up Windows icon.
def icon():
    pixels = bytearray()
    for y in reversed(range(32)):
        for x in range(32):
            ink = abs(x + abs(y-15) - 15) <= 1 and 9 <= y <= 21 or 17 <= x <= 25 and 20 <= y <= 22
            visible = max(5-x,x-26,0)**2 + max(5-y,y-26,0)**2 <= 25
            pixels.extend((181,239,86,255) if ink else (47,30,19,255) if visible else (0,0,0,0))
    bmp = struct.pack('<IiiHHIIiiII',40,32,64,1,32,0,4096,0,0,0,0) + pixels + bytes(128)
    return struct.pack('<HHHBBBBHHII',0,1,1,32,32,0,0,1,32,len(bmp),22)+bmp

files = {
'etc/wsl.conf': b'''[boot]
systemd=false
[automount]
enabled=true
mountFsTab=false
[interop]
enabled=true
appendWindowsPath=false
[network]
generateHosts=true
generateResolvConf=true
''',
'etc/wsl-distribution.conf': b'''[oobe]
command=/usr/local/sbin/slim-first-boot
defaultUid=1000
defaultName=Slim-Core
[shortcut]
icon=/usr/local/share/slim.ico
''',
'usr/local/share/slim.ico': icon(),
'usr/local/sbin/slim-first-boot': Path('first-boot').read_bytes(),
'etc/apt/sources.list': b'''deb https://deb.debian.org/debian trixie main
deb https://deb.debian.org/debian trixie-updates main
deb https://deb.debian.org/debian-security trixie-security main
''',
'etc/apt/apt.conf.d/90slim': b'APT::Install-Recommends "false";\nAcquire::Languages "none";\n',
'etc/profile.d/slim.sh': b'export LANG=C.UTF-8\n',
'etc/motd': b'Slim Core 0.1.0 | Debian 13 | WSL2\n',
}
exclude={'etc/hosts','etc/hostname','etc/resolv.conf','etc/machine-id','var/lib/dbus/machine-id','var/lib/systemd/random-seed'}
out = Path('dist/Slim-Core-0.1.0-amd64.wsl')
out.parent.mkdir(exist_ok=True)
with tarfile.open('work/core.tar') as src, tarfile.open(out.with_suffix('.tmp'),'w:gz',compresslevel=6) as dst:
    for t in src:
        n=t.name.removeprefix('./')
        if n in files or n in exclude: continue
        assert not n.startswith(('home/','root/.ssh','etc/ssh/ssh_host_'))
        if t.isfile():
            data=src.extractfile(t).read()
            assert os.fsencode(Path.cwd()) not in data and b'mmdebstrap.' not in data, n
            if n=='etc/shadow': assert all(line.split(b':')[1] in (b'!',b'*',b'!!') for line in data.splitlines())
            if n=='var/lib/dpkg/status':
                packages=sorted(re.search(r'^Package: (.*)',p,re.M)[1]+' '+re.search(r'^Version: (.*)',p,re.M)[1] for p in data.decode().split('\n\n') if 'Status: install ok installed' in p)
                Path('dist/packages.txt').write_text('\n'.join(packages)+'\n')
            dst.addfile(t,io.BytesIO(data))
        else: dst.addfile(t)
    for n,data in files.items():
        t=tarfile.TarInfo('./'+n); t.size=len(data); t.mtime=int(time.time())
        t.mode=0o755 if n.endswith('first-boot') else 0o644
        dst.addfile(t,io.BytesIO(data))
out.with_suffix('.tmp').replace(out)
Path('dist/SHA256SUMS').write_text(hashlib.file_digest(out.open('rb'),'sha256').hexdigest()+'  '+out.name+'\n')
