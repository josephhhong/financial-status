# Financial Status — 클라우드 동기화

기존 GitHub Pages(index.html)는 로컬 백업용으로 보존한다. 클라우드 화면은 cloud/index.html, 서버는 worker.js다. 실제 재무 데이터와 계정 이메일, 인증 설정은 저장소에 넣지 않는다.

## 최초 1회 배포
1. Cloudflare Workers & Pages > Create application > GitHub > josephhhong/financial-status.
2. Worker 이름 financial-status, production branch main, root directory /, build command 비워 둠, deploy command npx wrangler deploy. wrangler.jsonc가 SQLite Durable Object 및 정적 화면을 구성한다. Preview URL은 비활성화한다.
3. Worker의 Access 탭에서 production URL 보호를 활성화하고 Zero Trust Access 정책을 본인과 배우자의 정확한 이메일 두 개만 허용하도록 설정한다. Google 로그인은 기존 Identity Provider를 재사용할 수 있다. 공개 Bypass 정책을 만들지 않는다.
4. Access Application의 AUD와 팀 도메인을 확인한다. Worker Settings > Variables and Secrets에 TEAM_DOMAIN(https://팀이름.cloudflareaccess.com), POLICY_AUD(이 앱의 AUD), ALLOWED_EMAILS(두 이메일을 쉼표로 구분)를 설정하고 적용한다. 실제 값은 GitHub에 커밋하지 않는다. 설정 누락 시 서버는 403을 반환한다.
5. Worker URL에서 허용 계정 로그인 후 화면이 열리는지 확인한다. 미허용 계정 및 로그아웃 상태에서 /api/plan 접근이 차단되어야 한다.
6. 기존 GitHub Pages를 사용하던 PC에서 백업 저장을 누르고, 새 Worker 화면에서 그 JSON을 한 번 불러온다. 저장 완료 확인 후 다른 PC에서 로그인해 같은 잔액이 나타나는지 검증한다. 기존 편집 데이터가 없다면 최신 엑셀 기반 financial-status-latest.json을 사용한다.
7. 기존 GitHub Pages는 로컬 백업용이다. 이후에는 Worker URL을 사용한다.

## 동작
- 수정 즉시 서버 저장, 30초 간격 및 화면 복귀 시 조회. 서버에 저장되지 않은 변경이 있으면 상태 표시.
- revision 비교를 통한 동시 수정 충돌 방지. 충돌 시 JSON으로 먼저 백업하고 서버 최신화한다. 자동 병합하지 않는다.
- API는 Cloudflare Access JWT 서명, 발급자, AUD, 만료, 허용 이메일을 검증한다. PUT은 동일 Origin과 JSON 요청만 허용한다.
- 초기 서버 계획은 비어 있다. 공개 GitHub에 개인 데이터를 보관하지 않는다.
- 기존 화면의 금액 계산 및 데이터 형식을 유지한다. 실제 Cloudflare 런타임 및 계정 로그인 검증은 최초 배포 후 수행해야 한다.

공식 문서: https://developers.cloudflare.com/workers/ci-cd/builds/ , https://developers.cloudflare.com/workers/configuration/cloudflare-access/ , https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/
