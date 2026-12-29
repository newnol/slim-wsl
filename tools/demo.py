"""Run from repo root: uv run --with pillow python tools/demo.py (requires ffmpeg)."""
from pathlib import Path
import subprocess
from PIL import Image, ImageDraw, ImageFont

fontpath = next(p for p in map(Path, ['/mnt/c/Windows/Fonts/consola.ttf','C:/Windows/Fonts/consola.ttf','/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf']) if p.exists())
font = ImageFont.truetype(str(fontpath), 26)
small = ImageFont.truetype(str(fontpath), 21)
mint, cyan, white, soft = '#56efb5','#80dafa','#edf4ff','#a2b7ce'
frames=[]
for frame in range(120):
    t=frame/10
    im=Image.new('RGB',(1080,560),'#101a2a')
    d=ImageDraw.Draw(im)
    def label(x,y,s,c=white,f=font):
        assert x+d.textlength(s,font=f)<1080
        d.text((x,y),s,fill=c,font=f)
    d.rectangle((0,0,1080,58),fill='#1c2c42')
    label(40,16,'>_  PowerShell',white,small)
    label(823,16,'INSTALLER DEMO',soft,small)
    label(52,96,'>>>_  SLIM WSL',mint);label(300,96,'by newnol',cyan)
    if t < 4.2:
        label(52,165,'Choose your edition   /   v0.2.0',cyan)
        label(52,218,'Up/Down + Enter   |   1-3 select   |   Esc cancel',soft,small)
        selected=0 if t<1.3 else 1 if t<2.2 or t>=3.1 else 2
        for i,s in enumerate(['Core   Minimal Debian shell','Dev    Git, GCC, Python and Node.js','AI     Python, NumPy and scikit-learn']):
            on=i==selected
            y=287+i*65
            if on:d.rounded_rectangle((36,y-12,1043,y+44),9,fill='#163c40')
            label(52,y,('> ' if on else '  ')+str(i+1)+'  '+s,mint if on else white)
        label(872,287+65*selected,'ENTER' if t>3.6 else '',mint,small)
    else:
        label(52,154,'Dev  /  v0.2.0  /  AMD64  /  Debian 13',cyan,small)
        def step(i,y,s):
            label(52,y,f'[{i}/4]',cyan); label(150,y,s)
        step(1,215,'Checking release details')
        if t>=4.7:step(2,268,'Downloading image')
        if t>=4.9:
            p=min(1,(t-4.9)/3); n=int(p*24)
            label(150,311,'['+'='*n+'.'*(24-n)+f'] {int(p*100):3}%  {272.8*p:5.1f}/272.8 MiB',mint,small)
        if t>=8:step(3,361,'Verifying SHA256')
        if t>=8.5:label(500,361,'Checksum matched',mint)
        if t>=8.9:step(4,413,'Installing Slim-Dev into WSL 2')
        if 8.9<=t<10:label(650,413,'|/-\\'[frame%4],mint)
        if t>=10:label(52,493,'Create your Linux account with:  wsl -d Slim-Dev',mint)
    frames.append(im)
frames[0].save('assets/installer.gif',save_all=True,append_images=frames[1:],duration=100,loop=0,optimize=True)
subprocess.run(['ffmpeg','-loglevel','error','-y','-i','assets/installer.gif','-vf','fps=20,format=yuv420p','-c:v','libx264','-crf','18','-movflags','+faststart','assets/installer.mp4'],check=True)
