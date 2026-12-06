from pathlib import Path
import json

import pypdfium2 as pdfium
from pypdf import PdfReader
from PIL import Image, ImageDraw

root = Path(__file__).resolve().parents[2]
out = root / 'tmp/pdfs/review'
out.mkdir(parents=True, exist_ok=True)
summary = []
for path in sorted((root / 'docs/latex/out').glob('*.pdf')):
    reader = PdfReader(path)
    document = pdfium.PdfDocument(path)
    thumbs = []
    targets = []
    for i, page in enumerate(reader.pages):
        text = page.extract_text() or ''
        if any(s in text for s in ['Implementation update, 6 December', 'Latest implementation and evidence',
                                    'Additional AI-assisted hardening', 'contingency journal',
                                    'independent first-contact', 'Contact key verification']):
            targets.append(i)
        thumb = document[i].render(scale=0.40).to_pil().convert('RGB')
        cell = Image.new('RGB', (260, 390), 'white')
        thumb.thumbnail((250, 365))
        cell.paste(thumb, ((260-thumb.width)//2, 20))
        ImageDraw.Draw(cell).text((8, 3), f'Page {i+1}', fill='black')
        thumbs.append(cell)
    for offset in range(0, len(thumbs), 20):
        chunk = thumbs[offset:offset+20]
        sheet = Image.new('RGB', (1300, ((len(chunk)+4)//5)*390), '#cccccc')
        for j, cell in enumerate(chunk):
            sheet.paste(cell, ((j % 5)*260, (j//5)*390))
        sheet.save(out / f'{path.stem}-sheet-{offset//20+1}.png')
    for i in sorted(set(targets + [0, len(reader.pages)-1])):
        document[i].render(scale=1.3).to_pil().save(out / f'{path.stem}-page-{i+1}.png')
    summary.append(dict(file=path.name, pages=len(reader.pages), bytes=path.stat().st_size,
                        detail_pages=[i+1 for i in targets]))
    document.close()
print(json.dumps(summary, indent=2))
