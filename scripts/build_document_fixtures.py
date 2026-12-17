"""Author inert QA documents. The VBA procedure has one message and no automatic entry point."""
from pathlib import Path
from io import BytesIO
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED
import struct
from xml.sax.saxutils import escape

HERE=Path(__file__).resolve().parent
OUT=HERE.parent/'fixtures/behavior'
OUT.mkdir(parents=True,exist_ok=True)
END, FREE, FAT = 0xfffffffe, 0xffffffff, 0xfffffffd

def rec(kind, payload=b''):
    return struct.pack('<HI', kind, len(payload)) + payload

def num(kind,n=0,size=4):
    return rec(kind,n.to_bytes(size,'little'))

def packed(data):
    # The small authored source fits one chunk of literal groups.
    tokens=b''.join(b'\0'+data[i:i+8] for i in range(0,len(data),8))
    return b'\x01'+struct.pack('<H',0xb000 | (len(tokens)-1))+tokens

def ow(name,text):
    d = b''.join([num(1,1),num(2,0x409),num(0x14,0x409),num(3,1252,2),rec(4,b'ATWTraining'),
                  rec(5),rec(0x40),rec(6),rec(0x3d),num(7),num(8),num(9,1),b'\0\0',rec(0xc),rec(0x3c)])
    n=name.encode('ascii')
    w=name.encode('utf-16le')
    d+=b''.join([num(15,1,2),num(0x13,0xffff,2),rec(0x19,n),rec(0x47,w),rec(0x1a,n),rec(0x32,w),
                 rec(0x1c),rec(0x48),num(0x31,0),num(0x1e),num(0x2c,0xffff,2),rec(0x21),rec(0x2b),rec(0x10)])
    project=(f'ID="{{8B57B3B0-98EF-4F69-99CE-BB2964DD37C2}}"\r\nModule={name}\r\nName="ATWTraining"\r\n'
             'HelpContextID="0"\r\nVersionCompatible32="393222000"\r\n\r\n[Host Extender Info]\r\n'
             '&H00000001={3832D640-CF90-11CF-8E43-00A0C911005A};VBE;&H00000000\r\n')
    content={2:project.encode(),3:n+b'\0'+w+b'\0\0\0\0',4:packed(d),5:packed(text.encode('cp1252')),
             6:bytes.fromhex('cc61ffff000000')}
    mini=bytearray()
    links=[]
    spans={}
    for idx, raw in content.items():
        start=len(links)
        count=(len(raw)+63)//64
        spans[idx]=(start,len(raw))
        links += list(range(start+1,start+count))+[END]
        mini.extend(raw.ljust(count*64,b'\0'))
    def entry(name,kind,*,color=1,left=FREE,right=FREE,child=FREE,start=END,size=0):
        elem=bytearray(128)
        encoded=(name+'\0').encode('utf-16le')
        elem[:len(encoded)]=encoded
        struct.pack_into('<HBBIII',elem,64,len(encoded),kind,color,left,right,child)
        struct.pack_into('<IQ',elem,116,start,size)
        return bytes(elem)
    # The red-black directory trees use the CFB length-then-name sort order.
    # Directory sectors 0 and 1, then MiniFAT, root mini stream, FAT.
    directory=[entry('Root Entry',5,child=2,start=3,size=len(mini)),
               entry('VBA',1,left=FREE,child=5), entry('PROJECT',2,left=1,right=3,start=spans[2][0],size=spans[2][1]),
               entry('PROJECTwm',2,start=spans[3][0],size=spans[3][1]),
               entry('dir',2,start=spans[4][0],size=spans[4][1]),entry(name,2,left=4,right=6,start=spans[5][0],size=spans[5][1]),
               entry('_VBA_PROJECT',2,start=spans[6][0],size=spans[6][1])]
    rawdir=b''.join(directory).ljust(1024,b'\0')
    nmini=(len(mini)+511)//512
    sectors=[1,END,END]+list(range(4,3+nmini))+[END,FAT]
    fatidx=len(sectors)-1
    head=bytearray(512)
    head[:8]=bytes.fromhex('d0cf11e0a1b11ae1')
    struct.pack_into('<5H',head,24,0x3e,3,0xfffe,9,6)
    struct.pack_into('<9I',head,40,0,1,0,0,4096,2,1,END,0)
    struct.pack_into('<109I',head,76,fatidx,*([FREE]*108))
    minifat=struct.pack('<128I',*(links+[FREE]*(128-len(links))))
    fat=struct.pack('<128I',*(sectors+[FREE]*(128-len(sectors))))
    return bytes(head)+rawdir+minifat+mini.ljust(nmini*512,b'\0')+fat

C='http://schemas.openxmlformats.org/package/2006/content-types'
R='http://schemas.openxmlformats.org/package/2006/relationships'
A='http://schemas.openxmlformats.org/officeDocument/2006/relationships'
W='http://schemas.openxmlformats.org/wordprocessingml/2006/main'
V='http://schemas.microsoft.com/office/2006/relationships/vbaProject'
docx='application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml'
docm='application/vnd.ms-word.document.macroEnabled.main+xml'
def package(macro=None, link=None):
    content=f'<Types xmlns="{C}"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="{docm if macro is not None else docx}"/>'
    body='<w:p><w:r><w:t>Synthetic training notice</w:t></w:r></w:p>'
    rel=''
    if link:
        rel+=f'<Relationship Id="link1" Type="{A}/hyperlink" TargetMode="External" Target="{escape(link)}"/>'
        body+='<w:p><w:hyperlink r:id="link1"><w:r><w:t>Analyst training guide</w:t></w:r></w:hyperlink></w:p>'
    if macro is not None:
        content+='<Override PartName="/word/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/>'
        rel+=f'<Relationship Id="vba1" Type="{V}" Target="vbaProject.bin"/>'
    parts={'[Content_Types].xml':content+'</Types>', '_rels/.rels':f'<Relationships xmlns="{R}"><Relationship Id="main" Type="{A}/officeDocument" Target="word/document.xml"/></Relationships>',
           'word/document.xml':f'<w:document xmlns:w="{W}" xmlns:r="{A}"><w:body>{body}<w:sectPr/></w:body></w:document>',
           'word/_rels/document.xml.rels':f'<Relationships xmlns="{R}">{rel}</Relationships>'}
    if macro is not None:
        parts['word/vbaProject.bin']=macro
    out=BytesIO()
    with ZipFile(out,'w') as z:
        for path,raw in parts.items():
            info=ZipInfo(path,(2026,1,1,0,0,0));info.compress_type=ZIP_DEFLATED
            z.writestr(info,raw)
    return out.getvalue()

if __name__=='__main__':
    (OUT/'process-inventory.ps1').write_bytes(b"# Local inventory for analyst training.\r\nGet-Process\r\n")
    (OUT/'linked-bulletin.docx').write_bytes(package(link='https://bulletin.example.test/guide'))
    script='Attribute VB_Name = "Notice"\r\nOption Explicit\r\nPublic Sub ShowNotice()\r\n    MsgBox "ATW training bulletin"\r\nEnd Sub\r\n'
    (OUT/'macro-notice.docm').write_bytes(package(ow('Notice',script)))
