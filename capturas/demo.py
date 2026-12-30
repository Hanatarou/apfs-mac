# Builds the demo folder the screenshot disks are made from (all made up).
import os
from PIL import Image, ImageDraw
r='demo'
for d in ['Documents/thesis','Music/live','Photos/trip','Projects/site','Videos']: os.makedirs(f'{r}/{d}',exist_ok=True)
w=lambda p,d: open(f'{r}/{p}','wb').write(d)
w('README.txt',b'Demo disk used for the screenshots of Raw FS Manager.\n')
w('Documents/meeting-notes.md',b'# Meeting notes\n\n- Move the file server to the new disks\n- Keep the old array until the copy is verified\n- Review backups every Friday\n')
w('Documents/contract.pdf',b'%PDF-1.7\n'+bytes(231800)); w('Documents/budget-2026.xlsx',b'PK\x03\x04'+bytes(48200))
w('Documents/thesis/chapter-1.tex',bytes(120000)); w('Documents/thesis/figures.zip',bytes(59700))
w('Music/track-01.mp3',bytes(8900000)); w('Music/live/set.flac',bytes(8900000))
def scene(sky1,sky2,hill,name,size=(1600,1067)):
    W,H=size; im=Image.new('RGB',size); d=ImageDraw.Draw(im)
    for y in range(H):
        t=y/H; d.line([(0,y),(W,y)],fill=tuple(int(a+(b-a)*t) for a,b in zip(sky1,sky2)))
    d.ellipse([W*.68,H*.16,W*.80,H*.34],fill=(255,226,140))
    d.polygon([(0,H*.72),(W*.28,H*.42),(W*.52,H*.70),(W*.74,H*.50),(W,H*.74),(W,H),(0,H)],fill=hill)
    d.polygon([(0,H*.86),(W*.45,H*.66),(W,H*.90),(W,H),(0,H)],fill=tuple(c//2 for c in hill))
    im.save(f'{r}/Photos/{name}')
scene((40,90,170),(250,170,120),(60,110,90),'mountain-sunset.jpg')
scene((90,160,230),(220,240,250),(80,130,70),'valley.png')
scene((20,30,70),(120,90,150),(50,60,100),'evening.jpg')
scene((130,200,240),(250,250,240),(150,120,80),'trip/beach.jpg')
for f in ['index.html','style.css','app.js']: w('Projects/site/'+f,f'/* {f} */\n'.encode()*3)
w('Videos/holiday.mp4',bytes(12500000))
