"""Text-only PDF import. Parse out of process, with bounded input, output and runtime."""
import io
import sys
import os
import re
import json
import hashlib
import subprocess
from pathlib import Path

MAX_BYTES=12*1024*1024
MAX_PAGES=80

def worker():
    if sys.platform=='linux':
        import resource
        resource.setrlimit(resource.RLIMIT_AS,(660*1024**2,660*1024**2))
    from pypdf import PdfReader
    pdf=PdfReader(io.BytesIO(sys.stdin.buffer.read(MAX_BYTES+1)),strict=False)
    if pdf.is_encrypted: raise ValueError('Locked PDF')
    meta=pdf.metadata
    pages=[]
    for n in range(min(MAX_PAGES,len(pdf.pages))):
        t=pdf.pages[n].extract_text() or ''
        pages.append(t[:13500])
    print(json.dumps(dict(title=str(meta.title or '')[:200] if meta else '',pages=pages,
                           partial=len(pdf.pages)>MAX_PAGES)))

def extract(data):
    if len(data)>MAX_BYTES or not data.startswith(b'%PDF-'): raise ValueError('Choose a PDF up to 12 MB.')
    env={k:v for k,v in os.environ.items() if k.upper() in ('WINDIR','SYSTEMROOT','PATH','TEMP','TMP','HOME','LANG')}
    try:
        proc=subprocess.run([sys.executable,'-I',str(Path(__file__).resolve())],env=env,input=data,
                            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=23,check=True)
        result=json.loads(proc.stdout)
    except (subprocess.SubprocessError,ValueError,OSError) as error:
        raise ValueError('PDF parsing failed. Check the dependency, file integrity, password and size.') from error
    if sum(len(s.strip()) for s in result['pages'])<40:
        raise ValueError('No readable text. Scanned documents require OCR before import.')
    return result

def from_pdf(data,source='Local PDF',url='',label='',published=''):
    from archive import clean,document
    from analysis21 import text_iocs
    result=extract(data)
    file_id=hashlib.sha256(data).hexdigest()
    local=not url
    url=url or 'local-pdf:'+file_id
    chunks=[]; indicators=[]; page_map=[]
    for page,t in enumerate(result['pages'],1):
        if not t.strip():continue
        text=clean(t,13500)
        # Preserve page boundaries and short paragraphs on long pages.
        for part in re.findall(r'.{1,1000}(?:\s+|$)',text):
            chunks.append(part.strip())
            page_map.append(page)
        indicators.extend(text_iocs(t,published,page=page))
    # Repeated page headers and footers are not report text.
    from evidence import pdf_furniture
    cleaned=pdf_furniture(chunks)
    keep=[i for i,t in enumerate(cleaned) if t] or list(range(len(chunks)))
    chunks=[cleaned[i] or chunks[i] for i in keep];page_map=[page_map[i] for i in keep]
    title=clean(label or result['title'] or chunks[0][:135],200)
    return document(source,title,url,chunks[0],published,full=True,local=local,format='PDF',
                    file_sha256=file_id,page_map=page_map,passages=chunks,iocs=indicators,
                    partial=result['partial'],pages=len(result['pages']))

if __name__=='__main__': worker()
