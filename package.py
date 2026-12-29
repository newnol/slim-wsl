import io, os, struct, tarfile, time, hashlib, re
from pathlib import Path
import subprocess
from urllib.parse import quote

edition = os.getenv('EDITION', 'Core')
arch = subprocess.check_output(['dpkg','--print-architecture'], text=True).strip()
version = os.getenv('VERSION','local')
if edition not in ('Core','Dev','AI') or arch not in ('amd64','arm64') or not re.fullmatch('[a-zA-Z0-9.-]+',version):
    raise ValueError('Unsupported build parameters')
name = f'Slim-{edition}-{version}-{arch}'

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
'usr/local/bin/slim': Path('target/release/slim').read_bytes(),
'etc/slim-release': f'EDITION={edition}\nVERSION={version}\n'.encode(),
'etc/apt/sources.list': b'''deb https://deb.debian.org/debian trixie main
deb https://deb.debian.org/debian trixie-updates main
deb https://deb.debian.org/debian-security trixie-security main
''',
'etc/apt/apt.conf.d/90slim': b'APT::Install-Recommends "false";\nAcquire::Languages "none";\n',
'etc/profile.d/slim.sh': b'export LANG=C.UTF-8\n',
'etc/motd': b'Slim Core 0.1.0 | Debian 13 | WSL2\n',
}
exclude={'etc/hosts','etc/hostname','etc/resolv.conf','etc/machine-id','var/lib/dbus/machine-id','var/lib/systemd/random-seed'}
for key in ('etc/motd','etc/wsl-distribution.conf'):
    files[key] = files[key].replace(b'Core',edition.encode()).replace(b'0.1.0',version.encode())
out = Path(f'dist/{name}.wsl')
out.parent.mkdir(exist_ok=True)
with tarfile.open(f'work/{edition}-{arch}.tar') as src, tarfile.open(out.with_suffix('.tmp'),'w:gz',compresslevel=6) as dst:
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
                sources=set()
                for paragraph in data.decode().split('\n\n'):
                    if 'Status: install ok installed' not in paragraph: continue
                    fields=dict(re.findall(r'^([\w-]+): (.*)$',paragraph,re.M))
                    assert fields['Architecture'] in ('all',arch)
                    source=fields.get('Source',fields['Package']).split()
                    v=source[1].strip('()') if len(source)>1 else re.sub(r'\+b\d+$','',fields['Version'])
                    sources.add(f'https://snapshot.debian.org/package/{source[0]}/{quote(v)}/')
                Path(f'dist/{name}.sources.txt').write_text('\n'.join(sorted(sources))+'\n')
                Path(f'dist/{name}.packages.txt').write_text('\n'.join(packages)+'\n')
            dst.addfile(t,io.BytesIO(data))
        else: dst.addfile(t)
    for n,data in files.items():
        t=tarfile.TarInfo('./'+n); t.size=len(data); t.mtime=int(time.time())
        t.mode=0o755 if n=='usr/local/bin/slim' else 0o644
        dst.addfile(t,io.BytesIO(data))
    alias = tarfile.TarInfo('./usr/local/sbin/slim-first-boot')
    alias.type = tarfile.LNKTYPE
    alias.linkname = './usr/local/bin/slim'
    alias.mode = 0o755
    dst.addfile(alias)
out.with_suffix('.tmp').replace(out)
print(out, hashlib.file_digest(out.open('rb'),'sha256').hexdigest())
