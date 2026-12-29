/* 교육정보부 인수인계 사이트 — 비밀번호로 내용을 브라우저에서 푼다. 서버에는 암호문만 있다. */
'use strict';
const ITER = 600000;
const S = { data: null, key: null, docs: [], needs: [], fileCache: {} };
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (s) => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const enc = new TextEncoder();

/* ---------- 암호 풀기 ---------- */
async function deriveKey(pw, salt) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
}
async function gunzip(buf) {
  const ds = new DecompressionStream('gzip');
  const out = new Response(new Blob([buf]).stream().pipeThrough(ds));
  return new Uint8Array(await out.arrayBuffer());
}
async function unlock(pw) {
  const res = await fetch('data/bundle.enc', { cache: 'no-cache' });
  if (!res.ok) throw new Error('자료를 불러오지 못했습니다.');
  const buf = new Uint8Array(await res.arrayBuffer());
  if (String.fromCharCode(...buf.subarray(0, 4)) !== 'JHB1') throw new Error('자료 형식이 맞지 않습니다.');
  const salt = buf.subarray(4, 20), iv = buf.subarray(20, 32), ct = buf.subarray(32);
  const key = await deriveKey(pw, salt);
  let plain;
  try { plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct); }
  catch { const e = new Error('비밀번호가 맞지 않습니다.'); e.bad = true; throw e; }
  const json = new TextDecoder().decode(await gunzip(plain));
  S.key = key;
  S.data = JSON.parse(json);
}
async function fetchFile(id) {
  if (S.fileCache[id]) return S.fileCache[id];
  const res = await fetch(`files/${id}.enc`);
  if (!res.ok) throw new Error('파일을 찾지 못했습니다.');
  const buf = new Uint8Array(await res.arrayBuffer());
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.subarray(0, 12) }, S.key, buf.subarray(12));
  return (S.fileCache[id] = plain);
}
const MIME = { pdf: 'application/pdf', hwp: 'application/x-hwp', hwpx: 'application/vnd.hancom.hwpx', xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' };
async function openFile(id, page) {
  const it = S.data.library.find(l => l.id === id);
  if (!it) return;
  const isPdf = it.ext === 'pdf';
  const w = isPdf ? window.open('', '_blank') : null;
  if (w) w.document.write('<p style="font:16px sans-serif;padding:20px">파일을 푸는 중입니다…</p>');
  try {
    const plain = await fetchFile(id);
    const blob = new Blob([plain], { type: MIME[it.ext] || 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    if (isPdf && w) { w.location.href = url + (page ? `#page=${page}` : ''); }
    else { const a = document.createElement('a'); a.href = url; a.download = it.name; document.body.appendChild(a); a.click(); a.remove(); }
    setTimeout(() => URL.revokeObjectURL(url), 120000);
  } catch (e) { if (w) w.close(); alert(e.message || '파일을 열지 못했습니다.'); }
}
async function downloadFile(id) {
  const it = S.data.library.find(l => l.id === id);
  const plain = await fetchFile(id);
  const url = URL.createObjectURL(new Blob([plain], { type: MIME[it.ext] || 'application/octet-stream' }));
  const a = document.createElement('a'); a.href = url; a.download = it.name; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

/* ---------- 본문 가공 ---------- */
const clean = (t) => t.replace(/\\([\[\]\\*_#`~|>.\-+!()])/g, '$1').replace(/\*\*|__|`/g, '').replace(/\[([^\]]+)\]\([^)]*\)/g, '$1').replace(/^\s*[-*]\s+/gm, '').replace(/^\s*\d+\.\s+/gm, '').replace(/\|/g, ' ').replace(/^[\s:-]+$/gm, '').replace(/\s+/g, ' ').trim();
const hash = (s) => { let h = 5381; for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) | 0; return (h >>> 0).toString(36); };
const NEED = '확인이 필요한 항목';
function secId(line, state) {
  const t = line.replace(/^###\s+/, '').trim();
  const m = t.match(/^(\d+-\d+)\./);
  if (m) return 's' + m[1];
  if (t.startsWith(NEED)) return 'need';
  return 'h' + (state.n++);
}
function splitSections(md) {   // 장 본문을 ### 단위로 쪼갠다
  const out = []; const st = { n: 0 }; let cur = { id: 'top', title: '', lines: [] };
  for (const ln of md.split('\n')) {
    if (/^###\s+/.test(ln)) { out.push(cur); cur = { id: secId(ln, st), title: ln.replace(/^###\s+/, '').trim(), lines: [] }; }
    else if (/^##\s+/.test(ln)) { out.push(cur); cur = { id: 'top', title: ln.replace(/^##\s+/, '').trim(), lines: [] }; }
    else cur.lines.push(ln);
  }
  out.push(cur);
  return out.filter(s => s.lines.join('').trim() || s.title);
}
function buildIndex() {
  S.docs = []; S.needs = [];
  for (const ch of S.data.chapters) {
    for (const sec of splitSections(ch.md)) {
      S.docs.push({ k: 'ch', ch: ch.num, sec: sec.id, title: sec.title || ch.title, chTitle: ch.title, text: clean(sec.lines.join('\n')) });
      if (sec.id === 'need') {
        let label = '';
        for (const ln of sec.lines) {
          const li = ln.match(/^\s*(?:[-*]|\d+\.)\s+(.*)$/);
          if (li) { const t = clean(li[1]); if (t) S.needs.push({ ch: ch.num, chTitle: ch.title, label, text: t, id: hash(ch.num + t) }); }
          else if (ln.trim()) label = clean(ln);
        }
      }
    }
  }
  for (const it of S.data.library) {
    S.docs.push({ k: 'lib', id: it.id, title: it.title, page: null, text: it.title + ' ' + it.desc + ' ' + it.source + ' ' + it.name, meta: true });
    for (const c of it.chunks) S.docs.push({ k: 'lib', id: it.id, title: it.title, page: c.p, text: c.t.replace(/\s+/g, ' ') });
  }
  S.docs.forEach(d => { d.lower = d.text.toLowerCase(); d.tl = (d.title + ' ' + (d.chTitle || '')).toLowerCase(); });
}
function search(q) {
  const toks = q.toLowerCase().split(/\s+/).filter(Boolean);
  if (!toks.length) return { ch: [], lib: [] };
  const hits = [];
  for (const d of S.docs) {
    let score = 0, ok = true;
    for (const t of toks) {
      const inT = d.tl.includes(t); const i = d.lower.indexOf(t);
      if (i < 0 && !inT) { ok = false; break; }
      let n = 0, p = i; while (p >= 0 && n < 8) { n++; p = d.lower.indexOf(t, p + t.length); }
      score += (inT ? 6 : 0) + n;
    }
    if (ok) hits.push({ d, score });
  }
  hits.sort((a, b) => b.score - a.score);
  const ch = hits.filter(h => h.d.k === 'ch').slice(0, 30);
  const libMap = new Map();
  for (const h of hits.filter(h => h.d.k === 'lib')) {
    const g = libMap.get(h.d.id) || { id: h.d.id, title: h.d.title, score: 0, items: [] };
    g.score = Math.max(g.score, h.score); if (g.items.length < 3) g.items.push(h); libMap.set(h.d.id, g);
  }
  return { ch, lib: [...libMap.values()].sort((a, b) => b.score - a.score).slice(0, 15), toks };
}
function snippet(text, toks) {
  const low = text.toLowerCase(); let at = -1;
  for (const t of toks) { const i = low.indexOf(t); if (i >= 0 && (at < 0 || i < at)) at = i; }
  const s = Math.max(0, at - 50); let frag = text.slice(s, s + 170);
  frag = esc(frag);
  for (const t of toks) frag = frag.replace(new RegExp(esc(t).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi'), m => `<mark>${m}</mark>`);
  return (s > 0 ? '… ' : '') + frag + (s + 170 < text.length ? ' …' : '');
}

/* ---------- 화면 ---------- */
const view = $('#view');
function setNav(n) { $$('.nav a').forEach(a => a.classList.toggle('on', a.dataset.nav === n)); }
function chNeedCount(ch) { return S.needs.filter(n => n.ch === ch.num).length; }
function renderMd(md) {
  const html = marked.parse(md, { gfm: true });
  const box = document.createElement('div'); box.className = 'md'; box.innerHTML = html;
  $$('table', box).forEach(t => { const w = document.createElement('div'); w.className = 'tw'; t.replaceWith(w); w.appendChild(t); });
  $$('a', box).forEach(a => { a.target = '_blank'; a.rel = 'noopener noreferrer'; });
  const st = { n: 0 };
  $$('h3', box).forEach(h => {
    h.id = secId('### ' + h.textContent, st);
    if (h.id === 'need') {
      const sec = document.createElement('section'); sec.className = 'need';
      h.before(sec); sec.appendChild(h);
      while (sec.nextSibling && !/^H[23]$/.test(sec.nextSibling.tagName || '')) sec.appendChild(sec.nextSibling);
    }
  });
  return box;
}
function homeView() {
  setNav('home'); const d = S.data;
  const needAll = S.needs.length;
  view.innerHTML = `
  <section class="hero"><h1>${esc(d.site.title)}</h1><div class="sub">${esc(d.site.school)} · 기준일 ${esc(d.site.asOf)}</div>
   <p>${esc(d.site.intro)}</p>
   <form id="bigForm" class="bigsearch"><input id="bq" type="search" placeholder="무엇이 궁금한가요? 예: 추경, 인증서, 구독 해지" aria-label="검색"><button class="btn" type="submit">검색</button></form></section>
  <h2 class="sec-t">이럴 때 <small>자주 생기는 상황으로 바로 가기</small></h2>
  <div class="chips">${d.situations.map(s => `<a class="chip" href="#/ch/${s.to}">${esc(s.label)}</a>`).join('')}</div>
  <h2 class="sec-t">업무별 안내 <small>12개 장</small></h2>
  <div class="cards">${d.chapters.map(c => { const n = chNeedCount(c); return `<a class="ccard" href="#/ch/${c.num}"><span class="num">${c.num || '★'}</span><h3>${esc(c.title)}</h3><p>${esc(c.summary || '')}</p>${n ? `<span class="badge">확인 필요 ${n}</span>` : ''}</a>`; }).join('')}</div>
  <h2 class="sec-t">모아보기</h2>
  <div class="cards">
   <a class="ccard" href="#/todo"><span class="num">!</span><h3>확인 필요 항목 ${needAll}개</h3><p>아직 확인되지 않은 내용을 한곳에서 보고, 해결하면 체크한다.</p></a>
   <a class="ccard" href="#/lib"><span class="num">자</span><h3>자료실 ${d.library.length}개</h3><p>교육청 공문·지침·매뉴얼을 본문까지 검색해서 연다.</p></a>
  </div>`;
  $('#bigForm').addEventListener('submit', e => { e.preventDefault(); const v = $('#bq').value.trim(); if (v) location.hash = '#/search/' + encodeURIComponent(v); });
}
function chapterView(num, sec) {
  setNav('home');
  const c = S.data.chapters.find(x => x.num === num); if (!c) return homeView();
  const i = S.data.chapters.indexOf(c), prev = S.data.chapters[i - 1], next = S.data.chapters[i + 1];
  const body = renderMd(c.md.replace(/^# .*\n+/, ''));
  const heads = $$('h3', body).map(h => `<a href="#/ch/${num}/${h.id}" class="${h.id === 'need' ? 'need-l' : ''}">${esc(h.textContent)}</a>`).join('');
  view.innerHTML = `<div class="page-h"><h1>${c.num ? c.num + '. ' : ''}${esc(c.title)}</h1><span class="tag">기준일 ${esc(S.data.site.asOf)}</span>
   <div class="acts"><button class="btn small ghost tocbtn" id="tocBtn">목차</button><button class="btn small ghost" id="prBtn">이 장 인쇄</button></div></div>
   <div class="layout"><nav class="toc" id="toc"><b>이 장의 목차</b>${heads || '<span style="padding:6px 12px;display:block;color:#6B6B68">소제목이 없습니다</span>'}</nav>
   <div><article class="card" id="art"></article>
   <div class="pn">${prev ? `<a href="#/ch/${prev.num}"><small>이전</small>${prev.num ? prev.num + '. ' : ''}${esc(prev.title)}</a>` : '<span></span>'}${next ? `<a class="next" href="#/ch/${next.num}"><small>다음</small>${next.num}. ${esc(next.title)}</a>` : ''}</div></div></div>`;
  $('#art').appendChild(body);
  $('#prBtn').onclick = () => window.print();
  $('#tocBtn').onclick = () => $('#toc').classList.toggle('open');
  $$('#toc a').forEach(a => a.addEventListener('click', () => $('#toc').classList.remove('open')));
  if (sec) { const el = document.getElementById(sec); if (el) { setTimeout(() => { el.scrollIntoView({ block: 'start' }); el.classList.add('flash'); }, 30); } }
  else window.scrollTo(0, 0);
}
function todoView() {
  setNav('todo');
  const done = JSON.parse(localStorage.getItem('jh_done') || '{}');
  const chs = [...new Set(S.needs.map(n => n.ch))];
  let flt = null, hide = false;
  const draw = () => {
    const list = S.needs.filter(n => (flt === null || n.ch === flt) && !(hide && done[n.id]));
    const groups = {}; list.forEach(n => (groups[n.ch] = groups[n.ch] || []).push(n));
    const total = S.needs.length, dn = S.needs.filter(n => done[n.id]).length;
    $('#todoBody').innerHTML = Object.keys(groups).map(ch => {
      const c = S.data.chapters.find(x => String(x.num) === ch); let lastLab = null;
      return `<div class="card todo-g"><h3>${ch !== '0' ? ch + '. ' : ''}${esc(c.title)} <a href="#/ch/${ch}/need">장에서 보기 ›</a></h3>${groups[ch].map(n => {
        const lab = n.label && n.label !== lastLab ? `<div class="todo-lab">${esc(n.label)}</div>` : ''; lastLab = n.label;
        return `${lab}<label class="todo-i ${done[n.id] ? 'done' : ''}"><input type="checkbox" data-id="${n.id}" ${done[n.id] ? 'checked' : ''}><span>${esc(n.text)}</span></label>`;
      }).join('')}</div>`;
    }).join('') || '<div class="card">표시할 항목이 없습니다.</div>';
    $('#todoCount').textContent = `${dn} / ${total} 해결`;
    $$('#todoBody input').forEach(cb => cb.onchange = () => { if (cb.checked) done[cb.dataset.id] = 1; else delete done[cb.dataset.id]; localStorage.setItem('jh_done', JSON.stringify(done)); draw(); });
  };
  view.innerHTML = `<div class="page-h"><h1>확인 필요 항목 모아보기</h1><span class="tag" id="todoCount"></span><div class="acts"><button class="btn small ghost" id="hideBtn">해결한 것 숨기기</button><button class="btn small ghost" onclick="window.print()">인쇄</button></div></div>
   <div class="note">체크 표시는 지금 보는 브라우저에만 저장된다. 해결한 내용은 해당 장의 본문을 고치고, 변경 이력에 한 줄 남긴다.</div>
   <div class="filters" id="fl"><button class="fchip on" data-c="all">전체</button>${chs.map(c => `<button class="fchip" data-c="${c}">${c === 0 ? '한눈에' : c + '장'}</button>`).join('')}</div><div id="todoBody"></div>`;
  $$('#fl .fchip').forEach(b => b.onclick = () => { $$('#fl .fchip').forEach(x => x.classList.remove('on')); b.classList.add('on'); flt = b.dataset.c === 'all' ? null : Number(b.dataset.c); draw(); });
  $('#hideBtn').onclick = (e) => { hide = !hide; e.target.textContent = hide ? '해결한 것 보이기' : '해결한 것 숨기기'; draw(); };
  draw();
}
const fmtSize = (n) => n > 1048576 ? (n / 1048576).toFixed(1) + ' MB' : Math.round(n / 1024) + ' KB';
function libView() {
  setNav('lib'); const d = S.data;
  const sec = d.site.cats.map(cat => {
    const items = d.library.filter(l => l.cat === cat.id);
    if (!items.length && cat.id === 'etc') return '';
    const body = items.length ? `<div class="libgrid">${items.map(l => `<div class="lcard"><h4>${esc(l.title)}</h4><p>${esc(l.desc)}</p>
      <div class="meta"><span class="tagx">${esc(l.ext.toUpperCase())} · ${fmtSize(l.size)}</span><span>${esc(l.source)}</span>${l.searchable ? '' : '<span class="tagx warn">본문 검색 안 됨</span>'}</div>
      <div class="acts2">${l.ext === 'pdf' ? `<button class="btn small" data-open="${l.id}">열기</button>` : ''}<button class="btn small ghost" data-dl="${l.id}">내려받기</button></div></div>`).join('')}</div>`
      : `<div class="empty"><b>아직 올린 파일이 없습니다.</b> 업무포털·K-에듀파인으로 받은 NEIS 공문 첨부(PDF·한글)를 이 칸에 추가하면 본문까지 검색됩니다. 추가 방법은 저장소의 <code>README.md</code>를 보세요.</div>`;
    return `<h2 class="sec-t">${esc(cat.name)} <small>${esc(cat.desc)}</small></h2>${body}`;
  }).join('');
  const ext = `<h2 class="sec-t">바깥 자료 링크 <small>파일을 복사하지 않고 주소만 둔다</small></h2><div class="card ext"><ul>${d.external.map(e => `<li><a href="${esc(e.url)}" target="_blank" rel="noopener noreferrer">${esc(e.title)}</a> <span class="tagx">${esc(e.kind)}</span><br><span style="color:#6B6B68;font-size:14px">${esc(e.note)}</span></li>`).join('')}</ul></div>`;
  view.innerHTML = `<div class="page-h"><h1>자료실</h1><span class="tag">${d.library.length}개</span></div>
   <div class="note">위 검색창에서 입력하면 이 자료들의 본문까지 함께 찾는다. 글자가 그림으로 된 PDF는 파일 이름과 설명으로만 찾는다.</div>${sec}${ext}`;
  bindFileButtons();
}
function bindFileButtons() {
  $$('[data-open]').forEach(b => b.onclick = () => openFile(b.dataset.open, b.dataset.page));
  $$('[data-dl]').forEach(b => b.onclick = () => downloadFile(b.dataset.dl));
}
function searchView(q) {
  setNav(''); $('#q').value = q;
  const r = search(q);
  const chHtml = r.ch.map(h => `<div class="res"><h4><a href="#/ch/${h.d.ch}/${h.d.sec === 'top' ? '' : h.d.sec}">${h.d.ch ? h.d.ch + '장 · ' : ''}${esc(h.d.title)}</a></h4><div class="src">인계서 ${esc(h.d.chTitle)}</div><div class="snip">${snippet(h.d.text, r.toks)}</div></div>`).join('');
  const libHtml = r.lib.map(g => { const it = S.data.library.find(l => l.id === g.id); return `<div class="res"><h4>${esc(it.title)} ${it.ext === 'pdf' ? `<span class="openlnk" data-open="${it.id}">열기</span>` : `<span class="openlnk" data-dl="${it.id}">내려받기</span>`}</h4><div class="src">자료실 · ${esc(it.source)}</div>${g.items.map(h => `<div class="snip">${h.d.page ? `<b>p.${h.d.page}</b> ` : ''}${snippet(h.d.text, r.toks)}${h.d.page && it.ext === 'pdf' ? ` <span class="openlnk" data-open="${it.id}" data-page="${h.d.page}">이 쪽 열기</span>` : ''}</div>`).join('')}</div>`; }).join('');
  view.innerHTML = `<div class="page-h"><h1>검색: ${esc(q)}</h1><span class="tag">인계서 ${r.ch.length} · 자료실 ${r.lib.length}</span></div>
   ${!r.ch.length && !r.lib.length ? '<div class="card">찾은 내용이 없습니다. 단어를 줄이거나 다르게 써 보세요(예: “원격연수비” 대신 “연수비”).</div>' : ''}
   ${chHtml ? `<h2 class="sec-t">인계서</h2>${chHtml}` : ''}${libHtml ? `<h2 class="sec-t">자료실</h2>${libHtml}` : ''}`;
  bindFileButtons();
}
function logView() {
  setNav('log');
  view.innerHTML = `<div class="page-h"><h1>변경 이력</h1></div><article class="card"></article>`;
  $('.card', view).appendChild(renderMd(S.data.changelog.replace(/^# .*\n+/, '')));
}
function printView() {
  setNav('print');
  view.innerHTML = `<div class="page-h"><h1>전체 인쇄</h1><div class="acts"><button class="btn small ghost" onclick="window.print()">인쇄하기</button></div></div><div class="note">브라우저 인쇄 창에서 'PDF로 저장'을 고르면 전체를 파일 하나로 받을 수 있다. 12개 장이 장마다 새 쪽에서 시작한다.</div><div id="all"></div>`;
  for (const c of S.data.chapters) {
    const sec = document.createElement('section'); sec.className = 'print-ch card';
    sec.innerHTML = `<h2 style="font-size:24px;margin:0 0 8px">${c.num ? c.num + '. ' : ''}${esc(c.title)}</h2>`;
    sec.appendChild(renderMd(c.md.replace(/^# .*\n+/, ''))); $('#all').appendChild(sec);
  }
}
function route() {
  if (!S.data) return;
  const h = decodeURIComponent(location.hash || '#/').replace(/^#\/?/, '');
  const p = h.split('/');
  $('#toc')?.classList.remove('open');
  if (!h || h === '') return homeView();
  if (p[0] === 'ch') return chapterView(Number(p[1]), p[2] || '');
  if (p[0] === 'todo') return todoView();
  if (p[0] === 'lib') return libView();
  if (p[0] === 'log') return logView();
  if (p[0] === 'print') return printView();
  if (p[0] === 'search') return searchView(p.slice(1).join('/'));
  homeView();
}

/* ---------- 시작 ---------- */
async function start(pw, remember) {
  const btn = $('#lockBtn'); const msg = $('#lockMsg');
  btn.disabled = true; btn.textContent = '푸는 중…'; msg.textContent = '';
  try {
    await unlock(pw);
    if (remember) sessionStorage.setItem('jh_pw', pw);
    buildIndex();
    $('#lock').hidden = true; $('#app').hidden = false;
    $('#brandSub').textContent = S.data.site.school.replace('전주', '').replace('고등학교', '고');
    $('#asOf').textContent = '기준일 ' + S.data.site.asOf;
    route();
  } catch (e) {
    sessionStorage.removeItem('jh_pw');
    msg.textContent = e.bad ? '비밀번호가 맞지 않습니다. 다시 입력해 주세요.' : (e.message || '열지 못했습니다.');
    btn.disabled = false; btn.textContent = '열기';
  }
}
$('#lockForm').addEventListener('submit', e => { e.preventDefault(); const v = $('#pw').value; if (v) start(v, true); });
$('#searchForm').addEventListener('submit', e => { e.preventDefault(); const v = $('#q').value.trim(); if (v) location.hash = '#/search/' + encodeURIComponent(v); });
window.addEventListener('hashchange', route);
const saved = sessionStorage.getItem('jh_pw'); if (saved) start(saved, false);
