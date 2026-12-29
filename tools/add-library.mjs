// 자료실에 파일 하나 추가.  사용:
//   node tools/add-library.mjs <파일경로> <분류:privacy|system|ai|neis|etc> "<제목>" "<설명>" "<출처>"
// PDF는 글자를 뽑아 본문 검색에 넣는다(pdftotext 필요). 글자가 없는 PDF는 파일명으로만 찾을 수 있다.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const SRC = path.join(root, 'src');
const [file, cat, title, desc = '', source = ''] = process.argv.slice(2);
if (!file || !cat || !title) { console.error('사용법: node tools/add-library.mjs <파일> <분류> "<제목>" "<설명>" "<출처>"'); process.exit(1); }
const libPath = path.join(SRC, 'library.json');
const lib = JSON.parse(fs.readFileSync(libPath, 'utf8'));
const prefix = { privacy: 'p', system: 's', ai: 'a', neis: 'n', etc: 'x' }[cat] || 'x';
let num = 1; while (lib.some(l => l.id === prefix + String(num).padStart(2, '0'))) num++;
const id = prefix + String(num).padStart(2, '0');
const ext = path.extname(file).slice(1).toLowerCase();
fs.mkdirSync(path.join(SRC, 'library'), { recursive: true });
fs.copyFileSync(file, path.join(SRC, 'library', `${id}.${ext}`));
const chunks = [];
if (ext === 'pdf') {
  try {
    const raw = execFileSync('pdftotext', ['-layout', file, '-'], { maxBuffer: 1 << 28 }).toString('utf8');
    raw.split('\f').forEach((pg, i) => {
      const t = pg.replace(/[ \t\u00a0]+/g, ' ').replace(/\n\s*\n+/g, '\n').trim();
      if (t.length >= 15) chunks.push({ p: i + 1, t });
    });
  } catch { console.warn('글자를 뽑지 못했습니다. 파일명으로만 검색됩니다.'); }
}
lib.push({ id, cat, title, file: `${id}.${ext}`, name: path.basename(file), ext, size: fs.statSync(file).size, desc, source, searchable: chunks.length > 0, chunks });
fs.writeFileSync(libPath, JSON.stringify(lib));
console.log(`추가: ${id} ${title} (본문 검색 ${chunks.length ? '가능' : '불가'})`);
