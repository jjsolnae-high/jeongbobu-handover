// docs/ 의 암호화된 내용을 풀어 src/ 에 만든다.  사용: SITE_PASSWORD=... node tools/unpack.mjs
import fs from 'node:fs';
import path from 'node:path';
import { unpackBundle, unpackFile } from './crypto.mjs';
import { askPassword } from './util.mjs';

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const SRC = path.join(root, 'src');
const password = await askPassword();
const buf = fs.readFileSync(path.join(root, 'docs', 'data', 'bundle.enc'));
const { obj, key } = unpackBundle(buf, password);

fs.mkdirSync(path.join(SRC, 'chapters'), { recursive: true });
fs.mkdirSync(path.join(SRC, 'library'), { recursive: true });
const w = (p, s) => fs.writeFileSync(path.join(SRC, p), s);
w('chapters.json', JSON.stringify(obj.chapters.map(({ md, ...rest }) => rest), null, 1));
for (const c of obj.chapters) w(`chapters/${String(c.num).padStart(2, '0')}.md`, c.md);
w('library.json', JSON.stringify(obj.library));
w('situations.json', JSON.stringify(obj.situations, null, 1));
w('external.json', JSON.stringify(obj.external, null, 1));
w('site.json', JSON.stringify(obj.site, null, 1));
w('changelog.md', obj.changelog);
let n = 0;
for (const it of obj.library) {
  const enc = path.join(root, 'docs', 'files', `${it.id}.enc`);
  if (!fs.existsSync(enc)) continue;
  fs.writeFileSync(path.join(SRC, 'library', it.file), unpackFile(fs.readFileSync(enc), key));
  n++;
}
console.log(`풀기 완료: 장 ${obj.chapters.length}개, 자료 ${n}개 → src/`);
