# 교육정보부 인수인계 사이트

전주솔내고등학교 교육정보부장 업무 인수인계서와 지침 자료실을 담은 웹사이트다.
저장소는 공개 상태일 수 있으므로 **내용과 자료 파일은 모두 암호화되어 있다.** 비밀번호를 입력해야 브라우저에서 풀린다.

- 사이트: GitHub Pages(`main` 브랜치의 `/docs` 폴더)로 배포한다.
- 비밀번호: 이 저장소에 적혀 있지 않다. 인계받을 때 따로 전달받는다.

## 저장소에 있는 것

| 위치 | 내용 |
|---|---|
| `docs/index.html`, `app.js`, `style.css`, `vendor/` | 화면(내용 없음) |
| `docs/data/bundle.enc` | 인계서 12개 장, 검색용 글자, 상황별 바로가기, 변경 이력(암호문) |
| `docs/files/*.enc` | 자료실 PDF·한글 파일(암호문) |
| `tools/` | 풀기·만들기·자료 추가 도구 |
| `CLAUDE.md` | Claude에게 고치게 할 때 읽히는 안내 |

평문 원본(`src/`)은 저장소에 올리지 않는다(`.gitignore`). 필요할 때 비밀번호로 풀어서 만든다.

## 내용을 고치는 방법

필요한 것: Node.js 18 이상. PDF 자료를 추가할 때는 `pdftotext`(poppler)도 필요하다.

```bash
export SITE_PASSWORD='전달받은 비밀번호'
node tools/unpack.mjs          # docs/ 의 암호문을 풀어 src/ 에 만든다
# src/chapters/*.md 를 고친다 (Claude에게 말로 시켜도 된다)
node tools/build.mjs           # src/ 를 다시 암호화해 docs/ 에 만든다
git add docs && git commit -m "내용 수정" && git push
```

- 장 본문은 `src/chapters/00.md ~ 12.md`다. 고친 날짜와 내용은 `src/changelog.md` 맨 위에 한 줄 적는다.
- `확인이 필요한 항목` 소제목 아래 목록은 사이트의 「확인 필요」 모아보기에 자동으로 모인다. 소제목 글자를 바꾸지 않는다.
- `### 3-2. …`처럼 번호가 붙은 소제목은 「이럴 때」 바로가기(`src/situations.json`)가 가리킨다. 번호를 바꾸면 바로가기도 고친다.

### 자료 추가

```bash
node tools/add-library.mjs "파일경로.pdf" neis "제목" "한 줄 설명" "출처"
```

분류는 `privacy`(개인정보), `neis`, `system`(계정·시스템), `ai`(AI·에듀테크), `etc`(기타). 추가한 뒤 `node tools/build.mjs`를 실행한다.
**학생 이름이 들어간 문서, 비밀번호가 적힌 문서는 올리지 않는다.**

### 비밀번호를 바꾸려면

```bash
export SITE_PASSWORD='현재 비밀번호'; node tools/unpack.mjs
rm docs/data/bundle.enc docs/files/*.enc
export SITE_PASSWORD='새 비밀번호(12자 이상)'; node tools/build.mjs
git add -A docs && git commit -m "비밀번호 변경" && git push
```

이전 커밋 기록에는 이전 암호문이 남는다. 비밀번호가 새어 나갔다면 이전 비밀번호로 풀릴 수 있으므로, 그 사이에 올린 자료의 민감도를 따져 본다.

## 보안에 대해

- 암호화 방식: PBKDF2-SHA256(60만 회) + AES-256-GCM. 비밀번호가 길수록 안전하다. 12자 이상, 가능하면 20자 이상 무작위 문자열을 쓴다.
- 저장소가 공개면 암호문은 누구나 내려받을 수 있다. 짧거나 흔한 비밀번호는 시간을 들이면 풀릴 수 있다.
- 비밀번호는 화면을 연 탭에만 임시로 기억된다(탭을 닫으면 사라진다).
- 계정·비밀번호, 학생·교직원 실명, 성적 같은 개인정보는 이 사이트에 넣지 않는다.
