// src/ 의 내용을 암호화해서 docs/ 에 만든다.  사용: SITE_PASSWORD=... node tools/build.mjs
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { deriveKey, packBundle, packFile, readSalt } from './crypto.mjs';
import { askPassword } from './util.mjs';

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const SRC = process.env.SRC_DIR ? path.resolve(process.env.SRC_DIR) : path.join(root, 'src');
const OUT = path.join(root, 'docs');
const read = (p) => fs.readFileSync(path.join(SRC, p), 'utf8');
const readJson = (p) => JSON.parse(read(p));

if (!fs.existsSync(SRC)) { console.error('src 폴더가 없습니다. 먼저 node tools/unpack.mjs 를 실행하세요.'); process.exit(1); }

const password = await askPassword();
if (!password || password.length < 12) { console.error('비밀번호가 너무 짧습니다(12자 이상).'); process.exit(1); }

fs.mkdirSync(path.join(OUT, 'data'), { recursive: true });
fs.mkdirSync(path.join(OUT, 'files'), { recursive: true });
const bundlePath = path.join(OUT, 'data', 'bundle.enc');
let salt;
if (fs.existsSync(bundlePath)) salt = readSalt(fs.readFileSync(bundlePath));   // 기존 salt 유지 → 파일이 다시 바뀌지 않는다
else salt = crypto.randomBytes(16);
const key = deriveKey(password, salt);

const chapters = readJson('chapters.json').map(c => ({ ...c, md: read(`chapters/${String(c.num).padStart(2, '0')}.md`) }));
const library = readJson('library.json');
const site = readJson('site.json');
const bundle = {
  v: 1,
  builtAt: new Date().toISOString(),
  site,
  chapters,
  situations: readJson('situations.json'),
  external: readJson('external.json'),
  library,
  changelog: read('changelog.md'),
};
fs.writeFileSync(bundlePath, packBundle(bundle, key, salt));

// 자료 파일 암호화
const keep = new Set();
for (const it of library) {
  const p = path.join(SRC, 'library', it.file);
  if (!fs.existsSync(p)) { console.error('자료 파일이 없습니다:', it.file); process.exit(1); }
  const plain = fs.readFileSync(p);
  const outName = `${it.id}.enc`;
  fs.writeFileSync(path.join(OUT, 'files', outName), packFile(plain, key, it.id));
  keep.add(outName);
}
for (const f of fs.readdirSync(path.join(OUT, 'files'))) if (!keep.has(f)) fs.unlinkSync(path.join(OUT, 'files', f));   // 목록에서 뺀 자료 삭제
console.log(`완료: 장 ${chapters.length}개, 자료 ${library.length}개 → docs/`);
