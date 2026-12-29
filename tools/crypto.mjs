// 암호화 공통 모듈: PBKDF2-SHA256 → AES-256-GCM. 브라우저(app.js)와 같은 형식을 쓴다.
import crypto from 'node:crypto';
import zlib from 'node:zlib';

export const MAGIC = Buffer.from('JHB1');       // 묶음 파일 머리글
export const ITER = 600000;                      // 비밀번호 확장 반복 횟수(브라우저와 같아야 한다)

export function deriveKey(password, salt) {
  return crypto.pbkdf2Sync(Buffer.from(password, 'utf8'), salt, ITER, 32, 'sha256');
}
// 같은 내용이면 같은 결과가 나오도록 IV를 내용에서 만든다(저장소에 불필요한 변경이 쌓이지 않는다).
function ivFor(key, label, plain) {
  const h = crypto.createHmac('sha256', key).update(label).update(crypto.createHash('sha256').update(plain).digest()).digest();
  return h.subarray(0, 12);
}
function seal(key, iv, plain) {
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);   // WebCrypto 형식: 암호문 뒤에 태그
  return ct;
}
function open(key, iv, data) {
  const tag = data.subarray(data.length - 16);
  const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(data.subarray(0, data.length - 16)), d.final()]);
}
export function packBundle(obj, key, salt) {
  const plain = zlib.gzipSync(Buffer.from(JSON.stringify(obj), 'utf8'), { level: 9 });
  const iv = ivFor(key, 'bundle', plain);
  return Buffer.concat([MAGIC, salt, iv, seal(key, iv, plain)]);
}
export function readSalt(buf) {
  if (!buf.subarray(0, 4).equals(MAGIC)) throw new Error('묶음 파일 형식이 아닙니다.');
  return buf.subarray(4, 20);
}
export function unpackBundle(buf, password) {
  const salt = readSalt(buf);
  const key = deriveKey(password, salt);
  const iv = buf.subarray(20, 32);
  let plain;
  try { plain = open(key, iv, buf.subarray(32)); } catch { throw new Error('비밀번호가 맞지 않거나 파일이 손상되었습니다.'); }
  return { obj: JSON.parse(zlib.gunzipSync(plain).toString('utf8')), key, salt };
}
export function packFile(plain, key, id) {
  const iv = ivFor(key, 'file:' + id, plain);
  return Buffer.concat([iv, seal(key, iv, plain)]);
}
export function unpackFile(buf, key) {
  return open(key, buf.subarray(0, 12), buf.subarray(12));
}
