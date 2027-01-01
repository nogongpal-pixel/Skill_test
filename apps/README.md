# Skill Guard 데스크톱 배포

저장소 루트에서 Node.js 24와 pnpm 11.25.0을 사용합니다. 데스크톱 의존성은 `apps/desktop`에만 설치합니다. 소스에서 실행하려면 아래 두 명령을 사용하세요.

```sh
pnpm --dir apps/desktop install --frozen-lockfile --ignore-scripts
pnpm --dir apps/desktop start
```

## 빌드와 확인

```sh
node --test tests/*.test.mjs
pnpm --dir apps/desktop run package:win
pnpm --dir apps/desktop run package:linux
node apps/desktop/checksums.mjs
```

Windows에서 두 패키지를 만들 수 있습니다. Linux에서는 Linux 빌드 명령을 사용합니다. 결과는 `dist/desktop`에 생성됩니다. 배포할 파일은 Windows 설치 프로그램, Linux 패키지 두 종류와 `SHA256SUMS.txt`입니다. 개발용 폴더와 설치 중간 파일은 배포에서 제외합니다. 릴리스 버전을 올릴 때는 루트와 데스크톱의 `package.json` 및 `index.html`의 버전을 함께 변경하세요.

| 실행 환경 | 패키지 확인 |
|---|---|
| Windows x64 | `node apps/desktop/smoke.mjs "dist/desktop/win-unpacked/Skill Guard.exe"` |
| Linux x64 | `node apps/desktop/smoke.mjs dist/desktop/linux-unpacked/skill-guard` |
| Linux 패키지 정보 | `dpkg-deb --info dist/desktop/*.deb` |

`Build Skill Guard desktop` 워크플로는 GitHub에서 수동 실행할 수 있습니다. Windows와 Linux에서 각각 검사와 패키징을 진행하고 완성된 앱을 임시 프로필로 실행합니다. 성공하면 검증용 파일을 Actions 아티팩트로 남깁니다. 공개 릴리스는 별도로 진행합니다.

Windows 코드 서명은 배포자의 서명 환경을 구성한 후 빌드하세요. 서명 자격 증명이 없는 빌드는 서명되지 않습니다. 서명 후 최종 파일의 체크섬을 생성하세요. Linux에서는 샌드박스를 지원하는 데스크톱 환경에서 일반 사용자로 실행하세요.

## 데이터와 연결

로컬 스킬을 실행하거나 스킬 파일을 업로드하지 않습니다. 사용자가 선택한 폴더를 Chromium이 제공하는 범위에서 검사합니다. 권한이나 링크 때문에 누락된 파일이 있을 수 있습니다. 앱 시작 시 서버 자동 갱신 상태와 배포 목록을 확인하며 공개 GitHub 링크 검사와 게시자 조회도 네트워크 연결을 사용합니다. 외부 연결 대상은 GitHub API와 GitHub 원본 파일 서버입니다. 다운로드한 목록의 코드 실행 없이 데이터만 파싱합니다. 사용자가 GitHub 바로가기를 선택하면 시스템 브라우저에서 엽니다.
