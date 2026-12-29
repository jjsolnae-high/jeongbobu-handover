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
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt', 'encrypt']);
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
  S.key = key; S.salt = salt.slice();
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
   <div class="acts"><button class="btn small ghost tocbtn" id="tocBtn">목차</button><a class="btn small ghost" href="#/edit/${num}">이 장 고치기</a><button class="btn small ghost" id="prBtn">이 장 인쇄</button></div></div>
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
  const mode = localStorage.getItem('jh_libmode') === 'card' ? 'card' : 'list';
  const closed = JSON.parse(localStorage.getItem('jh_libclosed') || '{}');
  const btns = (l) => `${l.ext === 'pdf' ? `<button class="btn small" data-open="${l.id}">열기</button>` : ''}<button class="btn small ghost" data-dl="${l.id}">내려받기</button>`;
  const tags = (l) => `<span class="tagx">${esc(l.ext.toUpperCase())} · ${fmtSize(l.size)}</span>${l.searchable ? '' : '<span class="tagx warn">본문 검색 안 됨</span>'}`;
  const card = (l) => `<div class="lcard"><h4>${esc(l.title)}</h4><p>${esc(l.desc)}</p><div class="meta">${tags(l)}<span>${esc(l.source)}</span></div><div class="acts2">${btns(l)}</div></div>`;
  const row = (l) => `<div class="lrow"><div class="lr-t"><b>${esc(l.title)}</b><span>${esc(l.desc)}</span></div><div class="lr-s">${esc(l.source)}</div><div class="lr-m">${tags(l)}</div><div class="lr-a">${btns(l)}</div></div>`;
  const sec = (id, title, desc, count, body) => `<details class="libsec" data-id="${id}" ${closed[id] ? '' : 'open'}><summary><span class="st">${esc(title)}</span><span class="cnt">${count}</span><small>${esc(desc)}</small></summary><div class="libbody">${body}</div></details>`;
  const cats = d.site.cats.map(cat => {
    const items = d.library.filter(l => l.cat === cat.id);
    if (!items.length && cat.id === 'etc') return '';
    const body = items.length ? (mode === 'card' ? `<div class="libgrid">${items.map(card).join('')}</div>` : `<div class="lrows">${items.map(row).join('')}</div>`)
      : `<div class="empty"><b>아직 올린 파일이 없습니다.</b> 업무포털·K-에듀파인으로 받은 NEIS 공문 첨부(PDF·한글)를 이 칸에 추가하면 본문까지 검색됩니다. 추가 방법은 「편집」 메뉴 4번 또는 저장소의 <code>README.md</code>를 보세요.</div>`;
    return sec('cat-' + cat.id, cat.name, cat.desc, items.length, body);
  }).join('');
  const ext = sec('ext', '바깥 자료 링크', '파일을 복사하지 않고 주소만 둔다', d.external.length, `<div class="ext"><ul>${d.external.map(e => `<li><a href="${esc(e.url)}" target="_blank" rel="noopener noreferrer">${esc(e.title)}</a> <span class="tagx">${esc(e.kind)}</span><br><span style="color:#66655F;font-size:14px">${esc(e.note)}</span></li>`).join('')}</ul></div>`);
  view.innerHTML = `<div class="page-h"><h1>자료실</h1><span class="tag">${d.library.length}개</span></div>
   <div class="libbar"><div class="seg" role="group" aria-label="보기 방식"><button class="${mode === 'list' ? 'on' : ''}" data-mode="list">목록</button><button class="${mode === 'card' ? 'on' : ''}" data-mode="card">카드</button></div>
   <span class="sp"></span><button class="btn small ghost" id="libOpenAll">모두 펼치기</button><button class="btn small ghost" id="libCloseAll">모두 접기</button></div>
   <div class="note">검색 메뉴에서 입력하면 이 자료들의 본문까지 함께 찾는다. 글자가 그림으로 된 PDF는 파일 이름과 설명으로만 찾는다.</div>${cats}${ext}`;
  $$('[data-mode]').forEach(b => b.onclick = () => { localStorage.setItem('jh_libmode', b.dataset.mode); libView(); });
  const save = () => { const c = {}; $$('.libsec').forEach(x => { if (!x.open) c[x.dataset.id] = 1; }); localStorage.setItem('jh_libclosed', JSON.stringify(c)); };
  $$('.libsec').forEach(x => x.addEventListener('toggle', save));
  $('#libOpenAll').onclick = () => { $$('.libsec').forEach(x => x.open = true); save(); };
  $('#libCloseAll').onclick = () => { $$('.libsec').forEach(x => x.open = false); save(); };
  bindFileButtons();
}
function bindFileButtons() {
  $$('[data-open]').forEach(b => b.onclick = () => openFile(b.dataset.open, b.dataset.page));
  $$('[data-dl]').forEach(b => b.onclick = () => downloadFile(b.dataset.dl));
}
function searchForm(q) { return `<form id="pgForm" class="bigsearch pgsearch"><input id="pgq" type="search" value="${esc(q)}" placeholder="검색어를 입력하세요. 예: 추경, 인증서, 구독 해지" aria-label="검색" autofocus><button class="btn" type="submit">검색</button></form>`; }
function bindSearchForm() { const f = $('#pgForm'); if (f) f.addEventListener('submit', e => { e.preventDefault(); const v = $('#pgq').value.trim(); if (v) location.hash = '#/search/' + encodeURIComponent(v); }); }
function searchView(q) {
  setNav('search');
  if (!q.trim()) { view.innerHTML = `<div class="page-h"><h1>검색</h1></div>${searchForm('')}<div class="note">인계서 본문과 자료실 파일 본문을 함께 찾습니다. 단어를 띄어 쓰면 모두 들어 있는 곳만 보여 줍니다.</div>`; bindSearchForm(); return; }
  const r = search(q);
  const chHtml = r.ch.map(h => `<div class="res"><h4><a href="#/ch/${h.d.ch}/${h.d.sec === 'top' ? '' : h.d.sec}">${h.d.ch ? h.d.ch + '장 · ' : ''}${esc(h.d.title)}</a></h4><div class="src">인계서 ${esc(h.d.chTitle)}</div><div class="snip">${snippet(h.d.text, r.toks)}</div></div>`).join('');
  const libHtml = r.lib.map(g => { const it = S.data.library.find(l => l.id === g.id); return `<div class="res"><h4>${esc(it.title)} ${it.ext === 'pdf' ? `<span class="openlnk" data-open="${it.id}">열기</span>` : `<span class="openlnk" data-dl="${it.id}">내려받기</span>`}</h4><div class="src">자료실 · ${esc(it.source)}</div>${g.items.map(h => `<div class="snip">${h.d.page ? `<b>p.${h.d.page}</b> ` : ''}${snippet(h.d.text, r.toks)}${h.d.page && it.ext === 'pdf' ? ` <span class="openlnk" data-open="${it.id}" data-page="${h.d.page}">이 쪽 열기</span>` : ''}</div>`).join('')}</div>`; }).join('');
  view.innerHTML = `<div class="page-h"><h1>검색: ${esc(q)}</h1><span class="tag">인계서 ${r.ch.length} · 자료실 ${r.lib.length}</span></div>${searchForm(q)}
   ${!r.ch.length && !r.lib.length ? '<div class="card">찾은 내용이 없습니다. 단어를 줄이거나 다르게 써 보세요(예: “원격연수비” 대신 “연수비”).</div>' : ''}
   ${chHtml ? `<h2 class="sec-t">인계서</h2>${chHtml}` : ''}${libHtml ? `<h2 class="sec-t">자료실</h2>${libHtml}` : ''}`;
  bindSearchForm(); bindFileButtons();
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
  if (p[0] === 'edit') return editView(p[1] ? Number(p[1]) : null);
  if (p[0] === 'search') return searchView(p.slice(1).join('/'));
  homeView();
}


/* ---------- 편집 화면: 브라우저에서 고치고, 암호화된 파일을 내려받는다 ---------- */
const MAGIC = new Uint8Array([74, 72, 66, 49]); // JHB1
async function gzip(bytes) { const out = new Response(new Blob([bytes]).stream().pipeThrough(new CompressionStream('gzip'))); return new Uint8Array(await out.arrayBuffer()); }
const concat = (...a) => { const n = a.reduce((x, y) => x + y.length, 0), o = new Uint8Array(n); let k = 0; for (const y of a) { o.set(y, k); k += y.length; } return o; };
async function sealBundle(obj, key = S.key, salt = S.salt) {
  const plain = await gzip(enc.encode(JSON.stringify(obj)));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain));
  return concat(MAGIC, salt, iv, ct);
}
async function checkBundle(buf, key = S.key) {   // 내려받기 전에, 지금 비밀번호로 다시 풀려서 내용이 같은지 확인
  const iv = buf.subarray(20, 32), ct = buf.subarray(32);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  return JSON.parse(new TextDecoder().decode(await gunzip(plain)));
}
async function sealFile(bytes, key = S.key) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes));
  return concat(iv, ct);
}
function crc32(buf) {
  if (!crc32.t) { crc32.t = []; for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; crc32.t[n] = c >>> 0; } }
  let crc = 0xFFFFFFFF; for (let i = 0; i < buf.length; i++) crc = crc32.t[(crc ^ buf[i]) & 255] ^ (crc >>> 8);
  return (crc ^ 0xFFFFFFFF) >>> 0;
}
function makeZip(files) {   // 압축 없이 묶기만 하는 간단한 zip
  const parts = [], central = []; let off = 0;
  for (const f of files) {
    const name = enc.encode(f.name), crc = crc32(f.data), sz = f.data.length;
    const lh = new DataView(new ArrayBuffer(30));
    lh.setUint32(0, 0x04034b50, true); lh.setUint16(4, 20, true); lh.setUint16(6, 0x0800, true); lh.setUint16(12, 0x21, true);
    lh.setUint32(14, crc, true); lh.setUint32(18, sz, true); lh.setUint32(22, sz, true); lh.setUint16(26, name.length, true);
    parts.push(new Uint8Array(lh.buffer), name, f.data);
    const ch = new DataView(new ArrayBuffer(46));
    ch.setUint32(0, 0x02014b50, true); ch.setUint16(4, 20, true); ch.setUint16(6, 20, true); ch.setUint16(8, 0x0800, true); ch.setUint16(14, 0x21, true);
    ch.setUint32(16, crc, true); ch.setUint32(20, sz, true); ch.setUint32(24, sz, true); ch.setUint16(28, name.length, true); ch.setUint32(42, off, true);
    central.push(new Uint8Array(ch.buffer), name);
    off += 30 + name.length + sz;
  }
  const cd = central.reduce((a, b) => a + b.length, 0);
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true); end.setUint16(8, files.length, true); end.setUint16(10, files.length, true); end.setUint32(12, cd, true); end.setUint32(16, off, true);
  return new Blob([...parts, ...central, new Uint8Array(end.buffer)], { type: 'application/zip' });
}
const PREFIX = { privacy: 'p', system: 's', ai: 'a', neis: 'n', etc: 'x' };
const today = () => { const d = new Date(); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; };
let E = null, dirty = false;
window.addEventListener('beforeunload', e => { if (dirty) { e.preventDefault(); e.returnValue = ''; } });
function initEdit() {
  const d = S.data;
  E = { bodies: Object.fromEntries(d.chapters.map(c => [c.num, c.md.replace(/^# .*\n+/, '')])), sit: JSON.parse(JSON.stringify(d.situations)), ext: JSON.parse(JSON.stringify(d.external)), lib: JSON.parse(JSON.stringify(d.library)), newFiles: {}, removed: [], cur: d.chapters[0].num, tab: 'body', parts: null, part: 0 };
}
const partsOf = (body) => body.split(/^(?=### )/m);
const partLabel = (t) => /^### /.test(t) ? t.split('\n')[0].replace(/^###\s+/, '') : '장 맨 앞 설명';
function editView(chNum) {
  setNav('edit');
  if (!E) initEdit();
  if (chNum != null && E.bodies[chNum] !== undefined && chNum !== E.cur) { E.cur = chNum; E.parts = null; }
  if (chNum != null && E.bodies[chNum] !== undefined) E.tab = 'body';
  if (!E.parts) { E.parts = partsOf(E.bodies[E.cur]); E.part = E.parts.findIndex(t => t.trim()) || 0; if (E.part < 0) E.part = 0; }
  const d = S.data, mk = () => { dirty = true; if ($('#dirtyBar')) $('#dirtyBar').hidden = false; };
  const tabs = [['body', '본문 고치기'], ['links', '바로가기·링크'], ['lib', '자료실 파일'], ['save', '저장·비밀번호']];
  view.innerHTML = `<div class="page-h"><h1>편집</h1><span class="tag">비밀번호를 아는 사람만</span></div>
   <ol class="steps"><li><b>1</b>고친다<small>아래 탭에서</small></li><li><b>2</b>저장 파일 만들기<small>「저장」 탭</small></li><li><b>3</b>GitHub에 올린다<small>받은 zip의 docs 폴더</small></li></ol>
   <div class="dirtybar" id="dirtyBar" ${dirty ? '' : 'hidden'}>고친 내용이 있습니다. 저장해서 올리기 전에 이 화면을 닫으면 사라집니다. <button class="btn small" id="goSave">저장하러 가기</button></div>
   <div class="tabs" role="tablist">${tabs.map(([k, n]) => `<button role="tab" data-tab="${k}" class="${E.tab === k ? 'on' : ''}">${n}</button>`).join('')}</div><div id="tabBody"></div>`;
  $$('.tabs [data-tab]').forEach(b => b.onclick = () => { E.tab = b.dataset.tab; editView(); });
  $('#goSave').onclick = () => { E.tab = 'save'; editView(); };
  const tb = $('#tabBody');
  if (E.tab === 'links') return editLinks(tb, mk);
  if (E.tab === 'lib') return editLib(tb, mk);
  if (E.tab === 'save') return editSave(tb);
  editBody(tb, mk);
}
function editBody(tb, mk) {
  const d = S.data;
  const chOpts = d.chapters.map(c => `<option value="${c.num}" ${c.num === E.cur ? 'selected' : ''}>${c.num ? c.num + '. ' : ''}${esc(c.title)}</option>`).join('');
  const drawOpts = () => E.parts.map((t, i) => (i === 0 && !t.trim()) ? '' : `<option value="${i}" ${i === E.part ? 'selected' : ''}>${esc(partLabel(t))}</option>`).join('');
  tb.innerHTML = `<section class="card"><div class="edrow"><label class="lbl">고칠 장<select id="edCh" aria-label="장 선택">${chOpts}</select></label><label class="lbl">고칠 부분<select id="edPart" aria-label="부분 선택">${drawOpts()}</select></label></div>
   <div class="tbar" id="tbar"><button class="btn small ghost" data-f="bold"><b>굵게</b></button><button class="btn small ghost" data-f="h3">소제목</button><button class="btn small ghost" data-f="ul">목록</button><button class="btn small ghost" data-f="ol">번호 목록</button><button class="btn small ghost" data-f="link">링크</button><button class="btn small ghost" data-f="table">표 넣기</button></div>
   <div class="edbox two"><textarea id="edTa" spellcheck="false" aria-label="본문"></textarea><div id="edPv" class="md edpv" aria-label="미리보기"></div></div>
   <div class="edrow"><button class="btn small ghost" id="edReset">이 부분 처음으로 되돌리기</button></div>
   <details class="cheat"><summary>글자 모양 도움말</summary><table><tr><th>이렇게 보이게</th><th>이렇게 쓴다</th></tr>
   <tr><td><b>굵은 글자</b></td><td><code>**굵은 글자**</code> (위 「굵게」 버튼)</td></tr><tr><td>소제목</td><td>줄 맨 앞에 <code>### </code> (「소제목」 버튼)</td></tr>
   <tr><td>• 목록</td><td>줄 맨 앞에 <code>- </code> (「목록」 버튼)</td></tr><tr><td>1. 번호 목록</td><td>줄 맨 앞에 <code>1. </code></td></tr>
   <tr><td>링크</td><td><code>[보일 글자](https://주소)</code> (「링크」 버튼)</td></tr><tr><td>표</td><td>「표 넣기」 버튼으로 틀을 넣고 칸의 글자만 고친다</td></tr></table>
   <p class="hint">소제목 <code>### 확인이 필요한 항목</code>의 글자는 바꾸지 마세요(모아보기가 이 글자를 찾습니다). <code>### 6-3.</code>처럼 번호가 붙은 소제목을 바꾸면 「바로가기·링크」 탭의 바로가기도 고쳐야 합니다.</p></details></section>`;
  const ta = $('#edTa'), pv = $('#edPv');
  const drawPv = () => { pv.innerHTML = ''; pv.appendChild(renderMd(ta.value)); };
  const load = () => { ta.value = E.parts[E.part] || ''; drawPv(); };
  const commit = () => { E.parts[E.part] = ta.value; E.bodies[E.cur] = E.parts.join(''); mk(); };
  load();
  let t = null; ta.oninput = () => { commit(); clearTimeout(t); t = setTimeout(drawPv, 250); };
  ta.onchange = () => { const body = E.bodies[E.cur]; E.parts = partsOf(body); const j = E.parts.findIndex(x => x === ta.value); E.part = j >= 0 ? j : E.parts.findIndex(x => x.trim() && partLabel(x) === partLabel(ta.value)); if (E.part < 0) E.part = 0; $('#edPart').innerHTML = drawOpts(); };
  $('#edCh').onchange = e => { E.cur = Number(e.target.value); E.parts = partsOf(E.bodies[E.cur]); E.part = Math.max(0, E.parts.findIndex(x => x.trim())); $('#edPart').innerHTML = drawOpts(); load(); };
  $('#edPart').onchange = e => { E.part = Number(e.target.value); load(); };
  $('#edReset').onclick = () => { if (!confirm('이 부분을 처음 상태로 되돌립니다. 고친 내용이 사라집니다.')) return; const orig = partsOf(S.data.chapters.find(c => c.num === E.cur).md.replace(/^# .*\n+/, '')); const key = partLabel(E.parts[E.part]); const o = orig.find(x => partLabel(x) === key); if (o === undefined) { alert('원래 글을 찾지 못했습니다. 이 부분은 직접 고쳐 주세요.'); return; } ta.value = o; commit(); drawPv(); };
  const wrapSel = (pre, post, ph) => { const s = ta.selectionStart, e = ta.selectionEnd, sel = ta.value.slice(s, e) || ph; ta.setRangeText(pre + sel + post, s, e, 'select'); };
  const linePrefix = (fn) => { let s = ta.selectionStart, e = ta.selectionEnd; const v = ta.value; s = v.lastIndexOf('\n', s - 1) + 1; let en = v.indexOf('\n', e); if (en < 0) en = v.length; const blk = v.slice(s, en).split('\n').map(fn).join('\n'); ta.setRangeText(blk, s, en, 'end'); };
  const fns = {
    bold: () => wrapSel('**', '**', '굵게 할 글자'),
    h3: () => linePrefix(l => l.replace(/^#+\s*/, '').replace(/^/, '### ')),
    ul: () => linePrefix(l => l.replace(/^\s*(?:[-*]|\d+\.)\s+/, '').replace(/^/, '- ')),
    ol: () => { let n = 0; linePrefix(l => `${++n}. ` + l.replace(/^\s*(?:[-*]|\d+\.)\s+/, '')); },
    link: () => { const url = prompt('연결할 주소를 넣어 주세요 (예: https://www.jbe.go.kr)'); if (url) wrapSel('[', `](${url})`, '보일 글자'); },
    table: () => { const s = ta.selectionStart; ta.setRangeText('\n\n| 제목1 | 제목2 | 제목3 |\n|---|---|---|\n| 내용 | 내용 | 내용 |\n| 내용 | 내용 | 내용 |\n\n', s, s, 'end'); },
  };
  $$('#tbar [data-f]').forEach(b => b.onclick = () => { ta.focus(); fns[b.dataset.f](); commit(); drawPv(); });
}
function editLinks(tb, mk) {
  tb.innerHTML = `<section class="card"><div class="card-h"><h2>「이럴 때」 바로가기</h2><span class="lab">이동 위치: 장번호/소제목번호 (예: 6/s6-3 → 6장 6-3)</span></div><div id="edSit"></div><button class="btn small ghost" id="edSitAdd">+ 바로가기 추가</button></section>
   <section class="card"><div class="card-h"><h2>바깥 자료 링크</h2></div><div id="edExt"></div><button class="btn small ghost" id="edExtAdd">+ 링크 추가</button></section>`;
  const drawSit = () => { $('#edSit').innerHTML = E.sit.map((r, i) => `<div class="edrow"><input data-k="label" data-i="${i}" value="${esc(r.label)}" placeholder="문구"><input data-k="to" data-i="${i}" value="${esc(r.to)}" placeholder="6/s6-3" style="max-width:130px"><button class="btn small ghost" data-del="${i}">삭제</button></div>`).join('');
    $$('#edSit input').forEach(inp => inp.oninput = () => { E.sit[inp.dataset.i][inp.dataset.k] = inp.value; mk(); });
    $$('#edSit [data-del]').forEach(b => b.onclick = () => { E.sit.splice(Number(b.dataset.del), 1); mk(); drawSit(); }); };
  $('#edSitAdd').onclick = () => { E.sit.push({ label: '', to: '' }); mk(); drawSit(); }; drawSit();
  const drawExt = () => { $('#edExt').innerHTML = E.ext.map((r, i) => `<div class="edgrp"><div class="edrow"><input data-k="title" data-i="${i}" value="${esc(r.title)}" placeholder="이름"><input data-k="kind" data-i="${i}" value="${esc(r.kind)}" placeholder="구분" style="max-width:150px"><button class="btn small ghost" data-del="${i}">삭제</button></div><input data-k="url" data-i="${i}" value="${esc(r.url)}" placeholder="https://..."><input data-k="note" data-i="${i}" value="${esc(r.note)}" placeholder="설명"></div>`).join('');
    $$('#edExt input').forEach(inp => inp.oninput = () => { E.ext[inp.dataset.i][inp.dataset.k] = inp.value; mk(); });
    $$('#edExt [data-del]').forEach(b => b.onclick = () => { E.ext.splice(Number(b.dataset.del), 1); mk(); drawExt(); }); };
  $('#edExtAdd').onclick = () => { E.ext.push({ title: '', url: '', note: '', kind: '참고' }); mk(); drawExt(); }; drawExt();
}
function editLib(tb, mk) {
  const catOpts = S.data.site.cats.map(c => `<option value="${c.id}">${esc(c.name)}</option>`).join('');
  tb.innerHTML = `<section class="card"><div class="card-h"><h2>자료실 파일</h2><span class="lab">PDF·한글 파일을 암호화해 추가한다</span></div><div id="edLib"></div>
   <div class="edadd"><b>새 파일 추가</b><div class="edrow"><input id="nfFile" type="file" aria-label="파일"><select id="nfCat">${catOpts}</select></div>
   <input id="nfTitle" placeholder="제목" aria-label="제목"><input id="nfDesc" placeholder="한 줄 설명" aria-label="설명"><input id="nfSrc" placeholder="출처 (예: 교육청 공문 첨부, 2027. 3. 5.)" aria-label="출처"><button class="btn small" id="nfAdd">목록에 추가</button>
   <p class="hint">이 화면에서 추가한 파일은 글자를 읽지 못해 <b>파일 이름·제목·설명으로만 검색</b>됩니다. <b>학생 이름이 든 파일, 비밀번호가 적힌 파일은 올리지 마세요.</b></p></div></section>`;
  const drawLib = () => { $('#edLib').innerHTML = E.lib.map(l => `<div class="edlib"><span><b>${esc(l.title)}</b> <small>${esc(l.name)}${E.newFiles[l.id] ? ' · 새로 추가(저장해야 반영)' : ''}</small></span><button class="btn small ghost" data-rm="${l.id}">목록에서 빼기</button></div>`).join('');
    $$('#edLib [data-rm]').forEach(b => b.onclick = () => { const id = b.dataset.rm; if (!confirm('자료실 목록에서 뺍니다. (저장소의 파일은 올리는방법.txt에 적힌 대로 따로 지워야 합니다)')) return; E.lib = E.lib.filter(l => l.id !== id); if (E.newFiles[id]) delete E.newFiles[id]; else E.removed.push(id); mk(); drawLib(); }); };
  drawLib();
  $('#nfAdd').onclick = async () => {
    const f = $('#nfFile').files[0], title = $('#nfTitle').value.trim(), cat = $('#nfCat').value;
    if (!f || !title) { alert('파일과 제목을 넣어 주세요.'); return; }
    if (f.size > 24 * 1048576) { alert('파일이 너무 큽니다(24MB 이하).'); return; }
    const ext = (f.name.split('.').pop() || 'bin').toLowerCase(), pre = PREFIX[cat] || 'x'; let n = 1;
    while (E.lib.some(l => l.id === pre + String(n).padStart(2, '0')) || E.removed.includes(pre + String(n).padStart(2, '0'))) n++;
    const id = pre + String(n).padStart(2, '0');
    E.newFiles[id] = await sealFile(new Uint8Array(await f.arrayBuffer()));
    E.lib.push({ id, cat, title, file: `${id}.${ext}`, name: f.name, ext, size: f.size, desc: $('#nfDesc').value.trim(), source: $('#nfSrc').value.trim(), searchable: false, chunks: [] });
    $('#nfFile').value = ''; $('#nfTitle').value = ''; $('#nfDesc').value = ''; $('#nfSrc').value = ''; mk(); drawLib();
  };
}
function editSave(tb) {
  tb.innerHTML = `<section class="card"><div class="card-h"><h2>저장 파일 만들기</h2></div>
   <p class="hint">고친 내용을 암호화한 zip 파일로 내려받습니다. 내려받은 뒤 아래 「GitHub에 올리는 법」대로 올리면 사이트에 반영됩니다.</p>
   <div class="edrow"><label class="lbl">기준일 <input id="svDate" type="date" value="${today()}"></label></div>
   <input id="svNote" placeholder="무엇을 바꿨나요? (필수, 변경 이력에 한 줄로 남습니다)" aria-label="변경 내용">
   <button class="btn" id="svBtn">저장 파일 만들기</button><p id="svMsg" class="hint" role="status"></p>
   <details class="cheat"><summary>GitHub에 올리는 법</summary><ol><li>내려받은 zip을 풉니다. <code>docs</code> 폴더가 나옵니다.</li><li>GitHub의 <code>jeongbobu-handover</code> 저장소를 열고 <b>Add file → Upload files</b>를 누릅니다.</li><li><code>docs</code> 폴더를 통째로 끌어다 놓습니다.</li><li>아래쪽 <b>Commit changes</b>를 누릅니다.</li><li>1~2분 뒤 사이트를 새로고침(Ctrl+F5)하면 반영됩니다.</li></ol></details></section>
   <section class="card"><details class="cheat" id="pwSec"><summary>비밀번호 바꾸기</summary>
   <p class="hint">새 비밀번호로 <b>모든 내용과 자료 파일을 다시 암호화</b>한 zip을 만듭니다. 올리기 전까지는 지금 비밀번호가 그대로 유효합니다. 고친 내용이 있으면 먼저 위에서 저장해 올린 뒤에 바꾸세요.</p>
   <input id="npw1" type="password" placeholder="새 비밀번호 (12자 이상)" autocomplete="new-password" aria-label="새 비밀번호"><input id="npw2" type="password" placeholder="새 비밀번호 한 번 더" autocomplete="new-password" aria-label="새 비밀번호 확인">
   <p class="hint">길고 흔하지 않은 글자 조합일수록 안전합니다(20자 이상 권장). <b>비밀번호를 잊으면 복구할 방법이 없습니다.</b> 저장소가 공개라서, 예전 비밀번호로 만든 암호문은 GitHub 기록에 남습니다.</p>
   <button class="btn" id="npwBtn">비밀번호 바꾼 파일 만들기</button><p id="npwMsg" class="hint" role="status"></p></details></section>`;
  $('#svBtn').onclick = async () => {
    const note = $('#svNote').value.trim(), msg = $('#svMsg'); msg.textContent = '';
    if (!note) { msg.textContent = '무엇을 바꿨는지 한 줄 적어 주세요.'; $('#svNote').focus(); return; }
    const date = $('#svDate').value || today();
    $('#svBtn').disabled = true; msg.textContent = '암호화하는 중…';
    try {
      const chapters = S.data.chapters.map(c => ({ ...c, md: `# ${c.title}\n\n` + E.bodies[c.num].replace(/\s+$/, '') + '\n' }));
      let log = S.data.changelog; const at = log.search(/\n- /); const line = `- ${date} · ${note}`;
      log = at >= 0 ? log.slice(0, at + 1) + line + '\n' + log.slice(at + 1) : log.replace(/\s*$/, '\n\n') + line + '\n';
      const obj = { ...S.data, v: 1, builtAt: new Date().toISOString(), site: { ...S.data.site, asOf: date }, chapters, situations: E.sit.filter(r => r.label && r.to), external: E.ext.filter(r => r.title && r.url), library: E.lib, changelog: log };
      const buf = await sealBundle(obj); const back = await checkBundle(buf);
      if (back.chapters.length !== chapters.length || back.changelog !== log) throw new Error('확인 단계에서 내용이 맞지 않았습니다. 저장하지 않았습니다.');
      const files = [{ name: 'docs/data/bundle.enc', data: buf }];
      for (const [id, data] of Object.entries(E.newFiles)) files.push({ name: `docs/files/${id}.enc`, data });
      const rm = E.removed.map(id => `docs/files/${id}.enc`);
      const guide = ['교육정보부 인수인계 사이트 — 고친 내용을 올리는 방법', '', '1. 이 zip을 풀면 docs 폴더가 나옵니다.', '2. GitHub의 jeongbobu-handover 저장소에서 [Add file] → [Upload files]를 누릅니다.', '3. 풀린 docs 폴더를 통째로 끌어다 놓습니다(같은 이름의 파일은 새것으로 바뀝니다).', '4. 아래쪽 [Commit changes]를 누릅니다.', '5. 1~2분 뒤 사이트를 새로고침(Ctrl+F5)하면 고친 내용이 보입니다.', '', `올라가는 파일: ${files.map(f => f.name).join(', ')}`, rm.length ? `\n저장소에서 직접 지울 파일(자료실에서 뺀 것): ${rm.join(', ')}\n방법: GitHub에서 파일을 열고 오른쪽 위 … → Delete file → Commit.` : '', '', `변경 내용: ${date} · ${note}`].join('\r\n');
      files.push({ name: '올리는방법.txt', data: enc.encode(guide) });
      const url = URL.createObjectURL(makeZip(files)); const a = document.createElement('a'); a.href = url; a.download = `인수인계사이트_수정본_${date}.zip`; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 60000);
      S.data = obj; buildIndex(); dirty = false; initEdit(); E.tab = 'save';
      msg.textContent = '저장 파일을 내려받았습니다. zip 안의 「올리는방법.txt」대로 GitHub에 올리세요. 올리기 전에는 이 브라우저 탭에서만 고친 내용이 보입니다.';
    } catch (e) { msg.textContent = '저장하지 못했습니다: ' + (e.message || e); }
    $('#svBtn').disabled = false;
  };
  $('#npwBtn').onclick = async () => {
    const msg = $('#npwMsg'), a = $('#npw1').value, b2 = $('#npw2').value; msg.textContent = '';
    if (dirty) { msg.textContent = '위에서 고친 내용이 아직 저장되지 않았습니다. 먼저 5번 저장을 하고 GitHub에 올린 뒤에 바꿔 주세요.'; return; }
    if (a.length < 12) { msg.textContent = '비밀번호는 12자 이상이어야 합니다.'; return; }
    if (a !== b2) { msg.textContent = '두 번 입력한 비밀번호가 서로 다릅니다.'; return; }
    if (!confirm('모든 내용과 자료 파일을 새 비밀번호로 다시 암호화합니다. 시간이 1분쯤 걸릴 수 있습니다. 계속할까요?')) return;
    const btn = $('#npwBtn'); btn.disabled = true;
    try {
      msg.textContent = '새 비밀번호로 준비하는 중…';
      const salt = crypto.getRandomValues(new Uint8Array(16)), key2 = await deriveKey(a, salt);
      const lib = S.data.library, files = [];
      for (let i = 0; i < lib.length; i++) {
        msg.textContent = `자료 파일을 다시 암호화하는 중… ${i + 1} / ${lib.length}`;
        let plain; try { plain = await fetchFile(lib[i].id); } catch { throw new Error(`「${lib[i].title}」 파일이 아직 저장소에 올라가 있지 않습니다. 먼저 올린 뒤 다시 하세요.`); }
        files.push({ name: `docs/files/${lib[i].id}.enc`, data: await sealFile(new Uint8Array(plain), key2) });
      }
      let log = S.data.changelog; const at = log.search(/\n- /), line = `- ${today()} · 비밀번호를 바꿨다(비밀번호 자체는 적지 않는다).`;
      log = at >= 0 ? log.slice(0, at + 1) + line + '\n' + log.slice(at + 1) : log.replace(/\s*$/, '\n\n') + line + '\n';
      const obj = { ...S.data, builtAt: new Date().toISOString(), changelog: log };
      const buf = await sealBundle(obj, key2, salt);
      const back = await checkBundle(buf, key2);
      const f0 = files[0].data; await crypto.subtle.decrypt({ name: 'AES-GCM', iv: f0.subarray(0, 12) }, key2, f0.subarray(12));
      if (back.chapters.length !== obj.chapters.length) throw new Error('확인 단계에서 내용이 맞지 않았습니다. 만들지 않았습니다.');
      files.unshift({ name: 'docs/data/bundle.enc', data: buf });
      const guide = ['교육정보부 인수인계 사이트 — 비밀번호를 바꾼 파일을 올리는 방법', '', '1. 이 zip을 풀면 docs 폴더가 나옵니다.', '2. GitHub의 jeongbobu-handover 저장소에서 [Add file] → [Upload files]를 누릅니다.', '3. 풀린 docs 폴더를 통째로 끌어다 놓습니다. 파일이 모두 새것으로 바뀝니다(전부 올라가야 합니다).', '4. 아래쪽 [Commit changes]를 누릅니다.', '5. 1~2분 뒤 사이트를 새로고침(Ctrl+F5)하고 새 비밀번호로 엽니다.', '', '주의: 일부만 올라가면 자료 파일이 열리지 않습니다. 이상하면 같은 zip을 다시 올립니다.', '예전 비밀번호는 더 이상 쓰지 않습니다. 새 비밀번호는 이 파일이나 저장소에 적지 마세요.'].join('\r\n');
      files.push({ name: '올리는방법.txt', data: enc.encode(guide) });
      msg.textContent = 'zip을 만드는 중…';
      const url = URL.createObjectURL(makeZip(files)); const el = document.createElement('a'); el.href = url; el.download = `인수인계사이트_새비밀번호_${today()}.zip`; document.body.appendChild(el); el.click(); el.remove(); setTimeout(() => URL.revokeObjectURL(url), 120000);
      msg.textContent = '내려받았습니다. 「올리는방법.txt」대로 docs 폴더를 GitHub에 올리면 그때부터 새 비밀번호로 바뀝니다. 새 비밀번호를 안전한 곳에 적어 두세요.';
      $('#npw1').value = ''; $('#npw2').value = '';
    } catch (e) { msg.textContent = '바꾸지 못했습니다: ' + (e.message || e); }
    btn.disabled = false;
  };
}

/* ---------- 시작 ---------- */
async function start(pw, remember) {
  const btn = $('#lockBtn'); const msg = $('#lockMsg');
  btn.disabled = true; btn.textContent = '푸는 중…'; msg.textContent = '';
  try {
    await unlock(pw);
    if (remember) sessionStorage.setItem('jh_pw', pw);
    buildIndex();
    $('#lock').hidden = true; $('#landing').hidden = true; $('#app').hidden = false;
    $('#brandSub').textContent = S.data.site.school.replace('고등학교', '고');
    $('#asOf').textContent = '기준일 ' + S.data.site.asOf;
    route();
  } catch (e) {
    sessionStorage.removeItem('jh_pw');
    msg.textContent = e.bad ? '비밀번호가 맞지 않습니다. 다시 입력해 주세요.' : (e.message || '열지 못했습니다.');
    btn.disabled = false; btn.textContent = '열기';
  }
}
$('#lockForm').addEventListener('submit', e => { e.preventDefault(); const v = $('#pw').value; if (v) start(v, true); });
window.addEventListener('hashchange', route);
const showLock = () => { $('#landing').hidden = true; $('#lock').hidden = false; setTimeout(() => $('#pw').focus(), 30); };
const showLanding = () => { $('#lock').hidden = true; $('#landing').hidden = false; };
$('#enterBtn').addEventListener('click', showLock);
$('#backLand').addEventListener('click', showLanding);
const saved = sessionStorage.getItem('jh_pw'); if (saved) start(saved, false); else showLanding();
