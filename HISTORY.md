# JQRL 작업 이력 (HISTORY)

최신 항목을 위에 추가한다. 각 항목에는 작업 내용과 다음 작업자를 위한 인수인계 사항을 적는다.

---

## 2026-12-11 : README 영어판 작성 (README.md / README.ko.md 분리)

### 작업 내용
* 기존 한국어 `README.md` 를 `git mv` 로 `README.ko.md` 로 이름을 바꾸었다. (Git 이력 유지)
* `README.md` 를 새로 만들고 `README.ko.md` 의 내용을 영어로 옮겨 적었다.
  * 절 구성, 표, 코드 예제, 명령 예시는 한국어판과 같다. 코드 안의 주석과 예제 문자열(`"비밀 메시지"` 등)도 영어로 바꾸었다.
  * PLAN.md, HISTORY.md, `docs/` 아래 문서(SECURITY, PERFORMANCE, HYBRID_FORMAT)는 한국어로만 되어 있다. 영어판의 안내 상자(blockquote)에 이 사실을 한 번 적었다.
* 두 문서 최상단에 서로 이동하는 링크를 달았다.
  * `README.md` : `**English** | [한국어](README.ko.md)`
  * `README.ko.md` : `[English](README.md) | **한국어**`
* 저장소 안에 `README.md` 를 링크하는 다른 파일은 없음을 확인하였다.
* "Maven" 절의 안내 문장을 다듬었다. ("Maven 의존성을 주입에 사용할 수 있다." → "`pom.xml` 의 `<dependencies>` 에 다음 의존성을 추가한다.") 영어판도 같이 고쳤다.

### 인수인계 사항
* **README 를 고칠 때는 두 문서를 함께 고친다.** 내용(특히 버전 번호, 코드 예제, 빌드 명령)이 어긋나지 않게 한다.
* GitHub 저장소 첫 화면에 기본으로 보이는 문서는 영어판 `README.md` 이다.
* `docs/` 문서를 영어로 옮기게 되면 영어판 README 의 안내 문구도 고친다.
* 이번 작업은 문서만 바꾸었으므로 빌드와 테스트는 실행하지 않았다.

---

## 2026-12-08 : pom.xml 에서 JDK 절대경로 제거, README 사용 예제 작성

### 배경
* GitHub 에 올리는 pom.xml 에 특정 PC 의 JDK 절대경로가 들어 있었다. (`jdk6.home`, `jdk8.home`, `jdk25.home` 기본값)
* 그 결과 기본 빌드가 JDK 6 과 JDK 8 을 모두 요구하였다. 모든 개발자에게 여러 JDK 설치를 강요할 수 없다.
* README.md 에는 사용 예제가 없었다.

### 작업 내용 (pom.xml)
* JDK 경로 property 의 기본값을 모두 지웠다. pom 에는 PC 고유 경로가 남아 있지 않다.
* **기본 빌드는 Maven 을 구동한 JDK 하나만 쓴다.**
  * 컴파일 : 그 JDK 의 javac 를 프로세스 안에서 실행하고 `-source 1.6 -target 1.6` 으로 컴파일한다.
    * `-Xlint` 항목은 property `compiler.lint` 로 옮겼다. 기본값은 `all,-path,-options` 이다.
    * `options` 를 끈 이유 : JDK 8 에서 나오는 부트 클래스 경로 경고를 없애기 위해서이다.
  * 테스트 : `test.jdk.home` 기본값이 `${java.home}`, `test.java.spec` 기본값이 `${java.specification.version}` 이다.
  * doclint 검사(antrun) : `executable` 을 지웠다. Ant 가 Maven 을 구동한 JDK 의 javac 를 찾는다.
  * javadoc 플러그인 : `javadocExecutable` 을 지웠다.
* **선택 프로파일** : JDK 경로는 개발자가 `-D` 나 자기 settings.xml 로 지정한다.
  * `compile-jdk6` : JDK 6 javac 를 fork 해서 컴파일한다. 이전의 기본 동작이다. 이때 `compiler.lint` 는 `all,-path` 이다.
  * `test-jdk6` 을 새로 만들었다. `test-jdk8`, `test-jdk25` 는 그대로 두었다.
  * 프로파일 없이 `-Dtest.jdk.home=... -Dtest.java.spec=...` 로 임의의 JDK 에서 테스트할 수 있다.
* **JDK 경로 점검**(antrun `check-jdk-paths`, validate 단계)을 추가하였다.
  * `compile.jdk.home`, `test.jdk.home` 의 `bin` 폴더가 없으면 필요한 속성 이름을 알려 주고 멈춘다.
  * 이전에는 `compile-jdk6` 에서 경로를 빠뜨리면 원인 설명 없이 "Compilation failure" 만 나왔다.
* 주석의 명령 예시도 자리표시자(`<JDK 6 설치 경로>`)로 썼다.

### 작업 내용 (README.md)
* 사용자가 쓴 앞부분(1~15행)은 그대로 두었다. "이후는 AI 작성" 아래만 고쳤다.
* 새로 쓴 절
  * "설치" : Maven 의존성
  * "사용 예제"
    * 0 : Provider 등록과 JVM 별 사용 가능 API 표
    * 1 : SHA-3, SHAKE, HMAC, PBKDF2
    * 2 : `JqrlCipher`, 패스워드 기반 키, `Cipher`, 바이트 배열 API
    * 3 : ML-KEM 하이브리드 암호화, PEM 키 저장과 복원, `JqrlKem` + HKDF
    * 4 : ML-DSA, 서명 옵션, SLH-DSA
  * "주의 사항"
* "빌드" 절을 새 구성에 맞게 다시 썼다.
  * 필요한 도구를 필수와 선택으로 나누었다.
  * "다른 JDK 로 검사하기"에 프로파일 표와 settings.xml 예시를 넣었다.
  * 배포 명령을 `-P release,compile-jdk6,test-jdk6` 로 바꾸었다.
  * "빌드가 자동으로 검사하는 것"을 고쳤다.
* "지원 예정 알고리즘"을 "지원 알고리즘"으로 바꾸었다.

### 검증 결과 (HJOW-X3D)
* pom.xml 에서 `X:/`, `Program Files` 같은 절대경로를 검색하여 없음을 확인하였다.

| 명령 | 결과 |
|---|---|
| `mvn clean verify` (JDK 8 만 사용) | 성공. 213개, 실패 0, 건너뜀 12 (JDK 8 기준과 같음) |
| `-P compile-jdk6,test-jdk6` | 성공. 213개, 실패 0, 건너뜀 16. JDK 6 javac 로 컴파일, 실행 JVM 1.6 |
| `-P test-jdk6` (JDK 8 javac 로 컴파일한 클래스를 JDK 6 에서 실행) | 성공. 213개, 실패 0, 건너뜀 16 |
| `-P test-jdk25 -Djdk25.home=<msjdk-25+36>` | 성공. 213개, 실패 0, 건너뜀 1 (느린 시험) |
| `-Dtest.jdk.home=<Zulu 21> -Dtest.java.spec=21` | `RuntimeEnvironmentTest` 통과. 실행 JVM 21 |

* 경로를 지정하지 않고 `-P compile-jdk6`, `-P test-jdk6`, `-P test-jdk25` 를 쓰면 `check-jdk-paths` 가 알맞은 안내 문구로 멈춘다.
* 임시 settings.xml 로 다음 두 가지를 확인하였다.
  * 프로파일 속성으로 준 `jdk6.home` 이 pom 프로파일에 쓰인다.
  * `activeProfiles` 에 `compile-jdk6` 을 넣으면 그 프로파일이 켜진다.
* **README 예제 검증**
  * 예제와 같은 코드를 담은 검증 프로그램을 만들었다. (저장소 밖 임시 폴더, 저장소에 넣지 않음)
  * JDK 6 javac 로 컴파일하고 JDK 6 과 JDK 25(Microsoft OpenJDK)에서 실행하여 모두 통과하였다.
    * Oracle JDK 6 에서 Provider 경유 `Cipher` 는 예상대로 `JCE cannot authenticate the provider JQRL` 로 거부되었다.
    * JDK 25 에서는 Provider 경유 대칭 암호화와 하이브리드 암호화가 모두 동작하였다.
  * 확인한 값
    * SHA3-256("hello") 는 파이썬 `hashlib` 결과와 같다.
    * ML-KEM-768 + AES-256-GCM 하이브리드 메시지는 평문보다 1108바이트 길다.
    * ML-KEM-768 캡슐화는 1088바이트, ML-DSA-65 서명은 3309바이트, SLH-DSA-SHA2-128f 서명은 17088바이트이다.

### 인수인계 사항
* **JDK 6 컴파일은 이제 선택이다.**
  * 기본 빌드에서 자바 7 이상 API 사용을 잡는 것은 `PolicyTest` 뿐이다. 이 시험은 클래스 이름 목록만 검사하므로 메소드 사용은 잡지 못한다.
  * 배포 전과 단계 완료 확인 때는 반드시 `-P compile-jdk6,test-jdk6` 로 확인한다.
  * JDK 8 javac 로 컴파일한 현재 클래스가 JDK 6 에서 모든 시험을 통과함은 확인하였다.
  * 다만 JDK 8 의 클래스 라이브러리를 기준으로 컴파일되므로 배포본은 JDK 6 javac 로 만든다.
* **배포 명령이 바뀌었다** : `mvn clean deploy -P release,compile-jdk6,test-jdk6 -Djdk6.home=...`
  * HJOW-X3D 한정 : `-Djdk6.home="C:/Program Files/Java/jdk1.6.0_45"`
  * 이 경로를 `C:\Apps\Maven\conf\settings.xml` 의 `ossrh` 프로파일 속성에 넣어 두면 `-D` 를 생략할 수 있다. (이번 작업에서는 settings.xml 을 고치지 않았다.)
* **HJOW-Athlon 한정** : 이전처럼 JDK 6 으로 컴파일하고 테스트하려면 다음을 settings.xml 에 넣는다.
  * 프로파일 속성 : `jdk6.home`, `jdk8.home`, `jdk25.home`
  * 필요하면 `activeProfiles` 에 `compile-jdk6`, `test-jdk6` 을 넣는다.
  * 위치는 `C:\Tools\Maven\conf\settings.xml` 이다. pom 이 더 이상 기본 경로를 주지 않으므로 넣지 않으면 기본 빌드는 JDK 8 만 쓴다.
* **README 예제를 고칠 때 주의할 점**
  * 자바 6 문법을 지킨다.
  * ChaCha20-Poly1305 키를 `SecretKeySpec` 으로 복원할 때 알고리즘 이름은 `"ChaCha20"` 이어야 한다. `"AES"` 로 주면 `InvalidKeyException` 이 난다.
  * 예제를 시험 코드(`src/test/java`)로 옮겨 두면 README 와 코드가 어긋나는 것을 막을 수 있다. 이 경우 test 소스에도 doclint 가 적용되므로 javadoc 이 필요하다.
* 8단계의 남은 항목 : 키 인코딩 명세 정리, javadoc 내용 전체 점검

---

## 2026-12-08 : Maven Central 배포 준비 (8단계 일부)

### 배경
* HJOW-X3D 에서 0.9.0 을 Maven Central 에 배포하려 했으나 Central Portal 검증에서 다음 이유로 거부되었다.
  * `Sources must be provided but not found in entries`
  * `Javadocs must be provided but not found in entries`
  * `Project URL is not defined`
* 당시 pom 에는 `developers`, `scm`, `maven-gpg-plugin`, `central-publishing-maven-plugin` 이 추가되어 있었다.
  * 업로드 묶음에는 `jqrl-0.9.0.jar` 와 `.pom`(서명과 체크섬 포함)만 있었다.

### 작업 내용 (pom.xml)
* `<url>https://github.com/HJOW/JQRL</url>` 을 추가하였다.
* `maven-source-plugin` 3.3.1 의 `jar-no-fork` 를 추가하였다. package 단계에서 `-sources.jar` 를 만든다.
* `maven-javadoc-plugin` 에 `jar` 실행(`attach-javadocs`)을 추가하였다. package 단계에서 `-javadoc.jar` 를 만든다.
  * 설정은 기존 `javadoc:javadoc` 과 같다. JDK 8 javadoc, doclint all, 경고가 있으면 실패한다.
* `maven-jar-plugin` MANIFEST 에 다음을 넣었다. (PLAN.md 8단계 항목)
  * `Implementation-*` 와 `Specification-*` 기본 항목
  * `Automatic-Module-Name: org.duckdns.hjow.jqrl`
* **GPG 서명과 Central 업로드를 `release` 프로파일로 옮겼다.**
  * 이전에는 기본 빌드에 들어 있었다. 그래서 `mvn clean verify` 를 할 때마다 GPG 서명을 해야 했다.
  * GPG 가 없는 PC 에서는 평소 빌드와 테스트가 실패하게 된다.
  * 배포 명령은 `mvn clean deploy -P release` 이다. 플러그인 설정(`autoPublish=true`, `waitUntil=uploaded`)은 그대로 두었다.
* `scm` 주소를 정리하였다.
  * GitHub 는 `git://` 을 지원하지 않는다. 그래서 `connection` 을 `scm:git:https://...` 로 바꾸었다.
  * `developerConnection` 은 `scm:git:ssh://git@github.com/...` 로 바꾸었다.
  * 끝의 `/` 를 뺐고, 들여쓰기를 2칸으로 맞추었다.
* 플러그인 버전은 property(`source.plugin.version`, `gpg.plugin.version`, `central.plugin.version`)로 옮겼다.
* README.md 에 결과물 표와 "Maven Central 배포" 절을 추가하였다.

### 검증 결과 (HJOW-X3D)
* `mvn clean verify`(JDK 8 로 Maven 구동) : 성공하였다.
  * 테스트는 JDK 6 에서 213개가 실행되었다. 실패는 0개, 건너뛴 테스트는 16개이다.
  * doclint 검사도 통과하였다.
  * 본 JAR, 소스 JAR(87개 `.java`, LICENSE, NOTICE 포함), javadoc JAR 이 생성되었다.
* `mvn clean deploy -P release -DskipTests -DskipUpload=true` : 성공하였다. (업로드하지 않음)
  * `target/central-publishing/central-bundle.zip` 에는 24개 파일이 들어 있다.
  * 파일은 본 JAR, 소스 JAR, javadoc JAR, pom 4개와, 각각의 `.asc` / `.md5` / `.sha1` / `.sha256` / `.sha512` 이다.
  * 4개 서명 모두 `gpg --verify` 로 유효함을 확인하였다.
  * 묶음 안 pom 에 `url`, `licenses`, `developers`, `scm` 이 모두 있다.
* **실제 업로드와 공개는 아직 하지 않았다.** 사용자가 `mvn clean deploy -P release` 로 실행한다.

### HJOW-X3D 한정 환경 정보
> 아래 내용은 PC **HJOW-X3D** 에만 해당한다.

* Maven : `C:\Apps\Maven` (3.8.8). 설정 파일은 `C:\Apps\Maven\conf\settings.xml` 이다. (`~/.m2/settings.xml` 은 없음)
* 로컬 Maven 저장소는 `H:/Libraries/MavenRepo` 이다.
* settings.xml 의 내용
  * server `central` : Central Portal 토큰
  * 기본 활성 프로파일 `ossrh` : `gpg.keyname`, `gpg.executable`(`C:\Program Files (x86)\GnuPG\bin\gpg.exe`)
  * `-P release` 를 주어도 settings.xml 의 기본 활성 프로파일은 그대로 적용된다.
* 서명 키 : EdDSA `EE3BC7A6CCF8AF8C4CBD2EDC7B117CADAA794253`
* JDK
  * `jdk1.6.0_45`, `jdk1.7.0_80`, `jdk1.8.0_202` 가 있다.
  * JDK 25 는 `graalvm-jdk-25`, `msjdk-25+36` 이다. `zuu25` 는 없다.
  * 그래서 `-P test-jdk25` 를 쓰려면 `-Djdk25.home=...` 을 지정해야 한다.

### 인수인계 사항
* **Central 에 공개된 버전은 지우거나 덮어쓸 수 없다.**
  * `autoPublish=true` 라서 검증을 통과하면 바로 공개된다.
  * 공개 전에 직접 확인하고 싶으면 `autoPublish` 를 `false` 로 바꾼다. 그러면 Central Portal 에서 "Publish" 를 눌러야 공개된다.
* 이전에 거부된 배포는 Central Portal 의 Deployments 에 FAILED 로 남아 있을 수 있다. 필요 없으면 Drop 한다.
* `waitUntil=uploaded` 라서 Maven 은 업로드만 하고 끝난다. 검증 결과는 Central Portal 에서 확인한다.
  * 콘솔에서 결과까지 보려면 `waitUntil` 을 `validated` 나 `published` 로 바꾼다.
* `maven-gpg-plugin` 은 1.6 그대로 두었다.
  * HJOW-X3D 에서 GnuPG 2.4.7(Gpg4win)과 gpg-agent 로 서명되는 것을 확인하였다.
* **기존 컴파일 경고 1건 (이번 작업과 무관)** : `MlDsa.java:794` 의 `[cast] redundant cast to int` 이다.
  * 0단계 기록에는 "경고 0건"으로 되어 있다. 이후 단계에서 생긴 것으로 보인다. 다음 작업에서 정리하면 된다.
* 8단계의 남은 항목 : README 정식 작성, 키 인코딩 명세 정리, javadoc 내용 전체 점검

---

## 2026-12-08 : 7단계(안정화 및 보안 점검) 완료

### 작업 내용
* **상수 시간성 검토** : 전체 소스를 검토하였다. 비밀 값에 의존하는 분기와 인덱스는 없고, 공개 데이터의 거부 샘플링과 서명 거부 반복만 규격대로 분기한다. 결과는 `docs/SECURITY.md` 1절에 있다.
  * 고친 것 : ML-DSA 의 비밀 계수 샘플링에 있던 `b % 5`(나눗셈)를 `b - 5 * ((b * 13) >> 6)` 으로 바꾸었다. (b 가 0 ~ 14 일 때 같은 값임을 확인)
* **민감 데이터 소거 보강**
  * `util.SecureBuffer` 를 추가하여 암호기와 서명기의 입력 버퍼를 대체하였다. (`ByteArrayOutputStream` 은 지울 수 없다.) `AeadCipherCore`, `HybridCipherCore`, `MlDsaSignature`, `SlhDsaSignature` 가 쓴다.
  * `AeadCipherCore` 는 nonce 재사용을 막으려고 직전 키와 nonce 를 통째로 들고 있었는데, 이제 (키, nonce) 의 SHA3-256 지문만 보관한다.
  * `Poly1305` 의 `r` 조각을 지울 수 있게 `final` 을 풀었다. `MlKem` 의 해시 입력 임시 배열, `HybridEncryption` 의 AEAD 키 복사본, `SymmetricKeys` 가 만든 임시 키 배열, SLH-DSA `chain` 의 중간값을 지운다.
* **예외 메시지 점검** : 모두 점검하였다. 키, 시드, 평문, 태그가 들어간 메시지는 없다. 인증 실패는 원인을 구분하지 않는다. (`docs/SECURITY.md` 3절)
* **스레드 안전성 정책** 을 문서화하였다. (`docs/SECURITY.md` 4절)
* **Provider 경유 `Cipher` 확인** : HJOW-Athlon 의 Oracle JDK 1.6.0_45, 1.7.0_80, 1.8.0_202 는 모두 `SecurityException: JCE cannot authenticate the provider JQRL` 로 거부하고, Azul Zulu 25 는 동작한다.
  JDK 1.7.0_80 은 `MessageDigest`, `Signature`, `KeyPairGenerator`, `JqrlCipher` 가 정상 동작함도 확인하였다. (`docs/SECURITY.md` 5절)
* **성능 측정** : `src/test/java/.../bench/Bench.java` 를 만들고 JDK 6 / 8 / 25 에서 측정하였다. (`docs/PERFORMANCE.md`)
* **금지 사항 점검** : `PolicyTest` 를 추가하였다. 모든 클래스 파일이 버전 50 이고 `com.sun`, `sun.misc`, 스프링, 자바 7 이상 API 를 참조하지 않는다. 외부 런타임 의존성은 없다. (`docs/SECURITY.md` 6절)
* 라이브러리 버전을 **0.9.0** 으로 올렸다. (`pom.xml`)

### 검증 결과 (HJOW-Athlon)
* `mvn clean verify` 가 기본(JDK 6), `-P test-jdk8`, `-P test-jdk25` 에서 모두 성공하였다. javadoc 검사도 통과하였다.
* 소거와 상수 시간 변경 뒤에도 NIST ACVP 벡터(ML-KEM, ML-DSA, SLH-DSA)와 JDK 25 상호운용성 시험, 모든 KAT 가 그대로 통과하였다.

### 인수인계 사항
* **다음 작업은 8단계(문서화 및 배포)** 이다. README.md 에 소개, 알고리즘 표, 설치, Provider 등록, 사용 예제(해시, 대칭, KEM/하이브리드, 서명), 제한 사항을 쓴다.
  하이브리드 형식 명세는 `docs/HYBRID_FORMAT.md` 에 이미 있다. 키 인코딩 명세는 거기 6절에 간단히 있으나 ML-DSA, SLH-DSA 를 더해 정리해야 한다.
* JAR, 소스 JAR, javadoc JAR 생성과 `Automatic-Module-Name` 은 pom.xml 에 아직 없다.
* **알려진 미해결 사항** : (1) SLH-DSA 개인키 PKCS#8 형식을 다른 구현과 교차 검증하지 못했다. (2) 외부 감사와 시간 측정 시험을 하지 않았다. (3) AES-256-GCM 이 1.5 MiB/s 로 느리다. 비트슬라이스 구현이 개선책이다.
  (4) SHAKE 계열 SLH-DSA 가 SHA2 계열보다 3배쯤 느리다. Keccak 최적화가 개선책이다.
* **Bench 측정 주의** : 측정 중에 다른 프로그램을 돌리면 값이 크게 흔들린다. (JDK 25 를 한 번 다른 작업과 겹쳐서 측정했다가 ChaCha 가 0.4 MiB/s 로 나와 다시 측정하였다.)

---

## 2026-12-08 : 6단계(비대칭 - SLH-DSA 전자서명) 완료

### 작업 내용
* **`sign.slhdsa` 패키지**
  * `SlhDsa` : FIPS 205 의 키 생성, 서명, 검증(내부 함수 포함)을 구현하였다. WOTS+, XMSS, 하이퍼트리, FORS, 주소(ADRS) 처리, `base_2^b`, 인덱스 분리를 포함한다. hedged, 결정적, 순수, 사전 해시(HashSLH-DSA)를 모두 지원한다.
  * `SlhHash`(`Sha2`, `Shake` 구현) : 해시 함수 `H_msg`, `PRF`, `PRF_msg`, `F`, `H`, `T_l`. SHAKE 계열은 `KeccakSponge` 를 재사용하고, SHA2 계열은 JDK 의 SHA-256/512 와 이 라이브러리의 `Hmac`, 자체 MGF1 을 쓴다.
  * `SlhDsaParameterSet`(12종), `SlhDsaPublicKey`(X.509), `SlhDsaPrivateKey`(PKCS#8), `SlhDsaSignature`(`SignatureSpi`), `SlhDsaKeyPairGenerator`, `SlhDsaKeyFactory`
  * SPI 의 이름별 중첩 클래스(`Sha2_128s` 등 12개씩)는 Provider 가 인자 없는 생성자로 만들어야 해서 필요하다. 자바 6 에는 `putService` 가 없다.
* `sign.PreHash` : ML-DSA 와 SLH-DSA 가 공유하는 서명 대상 `M'` 형식(순수 `0x00`, 사전 해시 `0x01`)과 사전 해시 함수 모음. 5단계의 `MlDsa` 에 있던 코드를 옮겼다. (`MlDsa.formatPure` 등은 위임하여 호환된다.)
* `JqrlProvider` 에 `Signature`, `KeyPairGenerator`, `KeyFactory` 를 `SLH-DSA`(범용, 기본 SHA2-128s)와 12종의 이름, OID 별칭(`2.16.840.1.101.3.4.3.20` ~ `.31`)으로 등록하였다.
* 테스트 : `SlhDsaKatTest`(3), `SlhDsaTest`(10)

### 검증 결과 (HJOW-Athlon)
* `mvn clean verify` 가 기본(JDK 6), `-P test-jdk8`, `-P test-jdk25` 에서 모두 성공하였다. javadoc 검사도 통과하였다. 테스트는 모두 212개이고, 건너뛰는 테스트는 JDK 6 에서 16개, JDK 8 에서 12개, JDK 25 에서 1개이다. (JDK 25 의 1개는 `-Djqrl.slow` 가 필요한 느린 시험)
* **NIST ACVP 벡터를 그대로 썼다.** `SLH-DSA-keyGen-FIPS205`, `SLH-DSA-sigGen-FIPS205`, `SLH-DSA-sigVer-FIPS205` 에서 일부(`src/test/resources/slhdsa/acvp-slhdsa.txt`, 1.7MB)를 뽑았다.
  * keyGen 24, sigGen 15, sigVer 18(올바른 서명 14, 변조된 메시지와 서명 4)이 모두 일치한다. **12종 파라미터 셋 모두**이다.
  * `mvn verify -Djqrl.slow=true` 로 느린 셋(s)의 키 생성과 서명까지 확인하였다. (JDK 6 에서 키 생성 10초, 서명 53초)
* 성능 (HJOW-Athlon, JDK 8, 1회 측정, 메시지 100바이트, JIT 가 덜 달궈진 상태)
  * 빠른 서명(f) : SHA2 계열 서명 124 / 195 / 486 ms(128 / 192 / 256), SHAKE 계열 358 / 585 / 1186 ms, 검증 8 ~ 34 ms
  * 작은 서명(s) : SHA2 계열 서명 2.6 / 4.5 / 3.9 초, SHAKE 계열 8.3 / 13.0 / 12.0 초, 키 생성 0.3 ~ 1.8 초, 검증 5 ~ 17 ms
  * SHAKE 계열이 SHA2 계열보다 3배쯤 느린 것은 Keccak 순열이 JDK 의 SHA-256 보다 느리기 때문이다. 필요하면 7단계에서 Keccak 을 최적화한다.

### 인수인계 사항
* **개인키 PKCS#8 형식은 교차 검증하지 못했다.** JDK 25 에 SLH-DSA 가 없다. 규격(IETF LAMPS)을 읽은 대로 `OCTET STRING` 안에 `OCTET STRING`(4n 바이트)을 담았고, 감싸지 않은 4n 바이트도 읽는다.
  공개키는 X.509 `SubjectPublicKeyInfo` 에 `PK.seed || PK.root` 이다. 이후 SLH-DSA 를 내장한 JDK 나 OpenSSL 3.5 와 교차 검증하는 것이 좋다.
* **`-Djqrl.slow=true`** : 느린 셋의 시험을 켠다. 별도 Maven 프로파일 대신 시스템 속성을 썼다. 기본 시험에서는 f 셋의 키 생성과 서명, 모든 셋의 검증만 한다.
* **ACVP 벡터의 `internal` 인터페이스** : `message` 가 `M'` 이다. 사전 해시와 순수 방식은 `external` 이고 컨텍스트가 있다.
* **재귀 구현** : `xmssNode`, `forsNode` 는 규격의 재귀 그대로이다. 트리 높이는 최대 9 라서 깊이 문제는 없다. 서명 속도를 올리려면 트리 해시를 반복문과 스택으로 바꾸거나 `KeccakSponge` 호출을 줄이는 것이 효과적이다.
* **`SlhDsa.isConsistentPrivateKey`** : 시드에서 `PK.root` 를 다시 계산해 개인키를 검사한다. s 셋에서는 수 초가 걸려서 키 객체 생성자에서는 부르지 않는다.
* **7단계 점검 대상** : `SlhDsaSignature` 의 메시지 버퍼, `SlhDsa` 가 만드는 `PRF` 출력(비밀 시드에서 나오는 WOTS+ 와 FORS 비밀 값은 지우지만 `forsNode`, `chain` 의 중간값은 지우지 않음)을 점검한다.
* **다음 작업** : 7단계(안정화와 보안 점검). 상수 시간성, 소거, 예외 메시지, 스레드 안전성 문서화, 성능 측정, 금지 사항 점검, Provider 경유 `Cipher` 동작 확인을 한다.

---

## 2026-12-08 : 5단계(비대칭 - ML-DSA 전자서명) 완료

### 작업 내용
* **`sign.mldsa` 패키지** (PLAN.md 3절 구조대로 `sign` 아래에 두었다.)
  * `MlDsa` : FIPS 204 의 KeyGen, Sign, Verify(내부 함수 포함)를 바이트 배열 수준으로 구현하였다. NTT(ζ=1753), ExpandA, ExpandS, ExpandMask, SampleInBall, Power2Round, Decompose, MakeHint, UseHint, 비트 패킹, 힌트 인코딩을 포함한다.
    * 모듈러 곱셈은 `x mod q` 를 곱셈과 시프트로 구하는 Barrett 방식이다. `Decompose` 의 나눗셈도 곱셈 상수(`(1<<48)/(2*γ2)+1`)로 한다. `2^23` 미만의 모든 입력에서 정확함을 전수 비교로 확인하였다.
    * 서명은 hedged(기본)와 결정적 방식을 모두 지원한다. 사전 해시(HashML-DSA)도 구현하였다.
    * `derivePublicKey` 는 개인키의 `ρ`, `s1`, `s2` 로 `t = A*s1 + s2` 를 다시 계산해 공개키를 만든다. 개인키 안의 `tr`, `t0` 이 맞는지도 확인하므로 개인키 일관성 검사로 쓴다.
  * `MlDsaParameterSet`, `MlDsaPublicKey`(X.509), `MlDsaPrivateKey`(PKCS#8, `expandedKey` 기본, seed / both 형식 지원), `MlDsaSignature`(`SignatureSpi`), `MlDsaKeyPairGenerator`, `MlDsaKeyFactory`
* `spec.SignatureParameterSpec` : 컨텍스트 문자열(0~255바이트), 결정적 서명 여부, 사전 해시 이름을 지정한다. 6단계 SLH-DSA 도 같이 쓴다.
* `JqrlProvider` 에 `Signature`, `KeyPairGenerator`, `KeyFactory` 를 `ML-DSA`(범용, 기본 65), `ML-DSA-44/65/87` 이름과 OID 별칭(`2.16.840.1.101.3.4.3.17` ~ `.19`)으로 등록하였다.
* 테스트 15개 : `MlDsaKatTest`(3), `MlDsaTest`(10), `MlDsaInteropTest`(2)

### 검증 결과 (HJOW-Athlon)
* `mvn clean verify` 가 기본(JDK 6), `-P test-jdk8`, `-P test-jdk25` 에서 모두 성공하였다. javadoc 검사도 통과하였다. 테스트는 모두 199개이고, 건너뛰는 테스트는 JDK 6 에서 15개, JDK 8 에서 11개, JDK 25 에서 0개이다.
* **NIST ACVP 벡터를 그대로 썼다.** `ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204`, `ML-DSA-sigVer-FIPS204` 에서 일부(`src/test/resources/mldsa/acvp-mldsa.txt`, 출처와 날짜는 머리말)를 뽑았다.
  keyGen 9, sigGen 24(결정적 12 + hedged 12, 순수, 사전 해시, 내부 인터페이스, 외부 μ), sigVer 29(올바른 서명 6, 변조된 메시지와 챌린지, z, 힌트 23)가 모두 일치한다.
* **JDK 25 상호운용성** : 세 파라미터 셋 모두에서 공개키와 개인키 인코딩이 JDK 가 만든 것과 바이트 단위로 같고, JQRL 서명을 JDK 가 검증하고 JDK 서명을 JQRL 이 검증한다.
* 성능 (HJOW-Athlon, JDK 8, 워밍업 후 평균, 메시지 100바이트) : ML-DSA-44 키 생성 0.9 ms, 서명 1.9 ms, 검증 0.5 ms / ML-DSA-65 0.9, 3.2, 0.8 ms / ML-DSA-87 1.7, 4.1, 1.4 ms

### 인수인계 사항
* **`c̃` 전체를 `SampleInBall` 에 넣는다.** 처음에는 앞 32바이트만 넣었는데, ML-DSA-44 는 통과하고 65, 87 만 실패하였다. FIPS 204 최종본은 `c̃`(λ/4바이트)를 모두 넣는다.
  (round 3 Dilithium 은 32바이트였다.) 이 차이는 ACVP 벡터가 아니었으면 놓치기 쉬운 것이었다.
* **개인키 인코딩** : ML-KEM 과 같다. JDK 25 는 `expandedKey` 형식만 읽으므로 `getEncoded()` 는 그 형식이다. seed 는 `encodeSeedForm()`(54바이트), both 는 `encodeBothForm()` 이다.
* **서명 거부 반복** : `signMu` 의 루프는 5000회로 막아 두었다. 올바른 개인키에서는 거의 나오지 않는 값이다. (규격의 기대 반복 횟수는 4~7회 안팎)
* **사전 해시** : SHA-2 해시는 JDK `MessageDigest` 에 있어야 쓸 수 있다. JDK 6 에는 SHA-224 와 SHA-512/t 가 없다. ACVP 벡터는 모든 JDK 에서 되는 해시(SHA-2 256/384/512, SHA-3, SHAKE)만 뽑았다.
* **문서 작성 시 주의** : HashML-DSA 의 `M'` 은 `0x01 || len(ctx) || ctx || DER(OID) || PH(M)` 이고, DER 은 `06 09 60 86 48 01 65 03 04 02 xx` 전체(태그와 길이 포함)이다. SHAKE128 은 32바이트, SHAKE256 은 64바이트로 해시한다.
* **7단계 점검 대상** : `MlDsa.signMu` 안의 `y`, `z`, `cs2` 등 중간 다항식과 `MlDsaSignature` 의 메시지 버퍼가 소거되는지 확인한다. (서명 대상 메시지는 비밀이 아닐 수 있으나, 버퍼는 `sign()` 뒤에 비우고 `Zeroizer` 로 덮는다.)
* **다음 작업** : 6단계(SLH-DSA). `SignatureParameterSpec` 과 `MlDsa` 의 사전 해시 방식(`formatPreHash`, `canonicalHash`)을 참고한다. JDK 25 에는 SLH-DSA 가 없어 ACVP 벡터가 유일한 기준이다.
  ACVP 폴더는 `SLH-DSA-keyGen-FIPS205`, `SLH-DSA-sigGen-FIPS205`, `SLH-DSA-sigVer-FIPS205` 이다. 느린 파라미터 셋(`-s`)은 별도 프로파일로 분리해야 한다.

---

## 2026-12-08 : 4단계(비대칭 - ML-KEM 과 하이브리드 암호화) 완료

### 작업 내용
* **`kem` 패키지**
  * `MlKem` : FIPS 203 의 K-PKE 와 ML-KEM(KeyGen, Encaps, Decaps)을 바이트 배열 수준으로 구현하였다. NTT, 다항식 산술, CBD, 압축, 인코딩, 입력 검사(캡슐화 키 모듈러 검사, 역캡슐화 키 해시 검사), 암묵적 거부를 포함한다.
    * 모듈러 곱셈은 나눗셈 대신 Barrett 환원(`x * floor(2^32/q) >> 32`)을 쓴다. 압축은 `floor(n/q)` 를 `n * (floor(2^40/q)+1) >> 40` 으로 계산한다. (`n < 2^23` 에서 정확함을 확인함)
    * 역캡슐화는 재암호화 결과 비교를 마스크로 하고 `ConstantTime.select` 로 진짜 비밀과 가짜 비밀 중 하나를 고른다.
    * `generateKeyPairFromSeed`, `encapsulateInternal` 은 KAT 용 결정적 함수이다. 일반 사용은 `generateKeyPair`, `encapsulate`, `decapsulate` 이다.
  * `MlKemParameterSet`(enum), `MlKemPublicKey`(X.509), `MlKemPrivateKey`(PKCS#8), `MlKemKeyPairGenerator`, `MlKemKeyFactory`, `JqrlKem`(Java 21 `javax.crypto.KEM` 과 같은 모양), `DecapsulateException`
  * `spec.NamedParameterSpec` : 파라미터 셋을 이름으로 지정한다. JDK 의 `NamedParameterSpec` 도 `getName()` 리플렉션으로 받는다.
* **`hybrid` 패키지** : `HybridEncryption`(정적 API와 형식), `HybridCipherCore`(`CipherCore` 구현), `HybridCipherSpi`(Provider 등록용 8개 클래스)
  * 형식과 유도 절차는 `docs/HYBRID_FORMAT.md` 에 적었다. ML-KEM 캡슐화 -> HKDF-SHA3-256 -> 키 32바이트 + nonce 12바이트 -> AES-256-GCM 또는 ChaCha20-Poly1305.
  * 헤더(4바이트)를 AEAD 의 추가 인증 데이터에 넣고, `info` 에 받는 사람의 공개키 해시를 넣었다. nonce 는 유도하므로 메시지에 싣지 않는다.
  * `JqrlCipher.getInstance("ML-KEM-768/AES-256-GCM")` 으로 쓰고, Provider 에는 `ML-KEM-768/AES-256-GCM/NoPadding` 으로 등록하였다. (JDK 는 변환 이름이 1개 또는 3개 요소여야 한다.)
  * 메시지마다 새 캡슐화를 하므로 암호기 객체를 `doFinal` 뒤에 다시 `init` 하지 않아도 된다.
* **`JqrlProvider`** 에 `KeyPairGenerator`, `KeyFactory`(ML-KEM, ML-KEM-512/768/1024, OID 별칭), `Cipher`(하이브리드 8종)를 등록하였다.
* 테스트 27개 : `MlKemKatTest`(5), `MlKemTest`(11), `MlKemInteropTest`(2), `HybridEncryptionTest`(4), `HybridCipherTest`(5)

### 검증 결과 (HJOW-Athlon)
* `mvn clean verify` 가 기본(JDK 6), `-P test-jdk8`, `-P test-jdk25` 에서 모두 성공하였다. javadoc 검사도 통과하였다. 테스트는 모두 184개이고, 건너뛰는 테스트는 JDK 6 에서 13개, JDK 8 에서 9개, JDK 25 에서 0개이다.
* **NIST ACVP 벡터를 그대로 썼다.** `ACVP-Server` 의 `ML-KEM-keyGen-FIPS203` 과 `ML-KEM-encapDecap-FIPS203` 를 내려받아 일부를 `src/test/resources/mlkem/acvp-mlkem.txt` 에 넣었다. (출처와 내려받은 날짜는 파일 머리말)
  keyGen 18, 캡슐화 18, 역캡슐화 30(변조된 암호문 15개 포함, 암묵적 거부 값이 일치), 캡슐화 키 검사 30, 역캡슐화 키 검사 30 이 모두 첫 시도에 일치하였다.
* **JDK 25 상호운용성** : 세 파라미터 셋 모두에서 공개키와 개인키 인코딩이 JDK 가 만든 것과 바이트 단위로 같고, JQRL 캡슐화 -> JDK 역캡슐화, JDK 캡슐화 -> JQRL 역캡슐화가 같은 공유 비밀을 낸다.
* 하이브리드 메시지는 JDK 25 의 HMAC-SHA3, AES-GCM, ChaCha20-Poly1305 로 이 라이브러리와 독립적으로 계산한 값과 일치한다. (`src/test/resources/hybrid/vectors.txt`)
* 성능 (HJOW-Athlon, JDK 8, 워밍업 후 평균) : ML-KEM-768 키 생성 0.36 ms, 캡슐화 0.59 ms, 역캡슐화 0.39 ms.

### 인수인계 사항
* **개인키 인코딩** : JDK 25 는 `expandedKey` 형식(`OCTET STRING` 안의 `dk`)만 읽는다. 그래서 `MlKemPrivateKey.getEncoded()` 는 `expandedKey` 형식이다. LAMPS 가 권하는 `seed` 형식은 `encodeSeedForm()`(86바이트)으로 낸다.
  seed 나 both 형식으로 읽은 키만 시드를 알고, `expandedKey` 로 읽은 키는 `getSeed()` 가 `null` 이다. 키 쌍 생성기는 시드를 보관한 키를 만든다.
* **OID** : ML-KEM 의 OID(`2.16.840.1.101.3.4.4.1` ~ `.3`)는 JDK 25 와 일치함을 확인하였다. 5, 6단계의 ML-DSA(`...3.4.3.17` ~ `.19`)도 JDK 25 로 확인할 수 있다.
  **JDK 25(Azul Zulu)에는 SLH-DSA 가 없다.** (`KeyPairGenerator` 에서 찾지 못함) 6단계에는 JDK 상호운용성 테스트를 만들 수 없고 ACVP 벡터가 유일한 기준이다.
* **키 알고리즘 이름** : JQRL 의 키는 `getAlgorithm()` 이 `ML-KEM-768` 처럼 파라미터 셋 이름까지 돌려준다. JDK 의 키는 `ML-KEM` 이다. 필요하면 `getParameterSet()` 을 쓴다.
* **Provider 의 `Cipher` 등록** : 하이브리드는 3요소 이름(`.../NoPadding`)으로 등록하였다. `JqrlCipher` 는 2요소 이름도 받는다.
  Oracle JDK 6 / 8 에서는 서명 검사 때문에 Provider 경유 `Cipher` 를 쓸 수 없으므로 `JqrlCipher` 를 쓴다. (`HybridCipherTest.throughProvider` 는 거기서 건너뛴다.)
* **ACVP 가져오는 법** : `https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/<폴더>/internalProjection.json` 에서 내려받는다.
  5, 6단계에서 `ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204`, `ML-DSA-sigVer-FIPS204`, `SLH-DSA-*-FIPS205` 폴더를 쓴다. 파일이 크므로 일부만 뽑아 텍스트로 바꾸어 넣는다. (HJOW-Athlon 에서 내려받기가 되는 것을 확인함)
* **7단계 점검 대상** : `MlKem` 의 `byte[]` 임시 값(`Bytes.slice` 로 만든 중간 비밀), `JqrlKem.Encapsulated.key()` 가 돌려주는 비밀키, `HybridCipherCore` 의 버퍼 소거를 확인한다.
  `MlKem.decapsulate` 안의 `int[]` 다항식(`kpkeDecrypt` 의 `u`, `v` 등)은 일부만 지운다. 공개 값이거나 비밀이 아닌 중간값이 대부분이지만 전수 점검이 필요하다.
* **다음 작업** : 5단계(ML-DSA). `Shake`(SHAKE128/256 의 `squeeze` 연속 호출)와 `ConstantTime` 을 쓴다. ML-KEM 과 같은 상수 시간 원칙(Barrett 환원, 나눗셈 금지)을 적용한다.

---

## 2026-12-08 : 3단계(양방향 암호화 - 대칭) 완료

### 작업 내용
* **`symmetric` 패키지**
  * `AesEngine` : AES 암호화 방향만 구현하였다. 키 128/192/256. S-box 표와 T-table 을 쓰지 않는다.
    GF(2^8) 에서 `x^254` 로 역원을 구하고 아핀 변환을 적용해 S-box 값을 만든다. 64비트 정수 하나에 8바이트를 담아 한꺼번에 계산하며 분기가 없다.
  * `GHash` + `AesGcm` : AES-256-GCM. GF(2^128) 곱셈을 표 없이 비트마다 마스크로 처리한다. nonce 1바이트 이상(12바이트 권장), 태그 12~16바이트.
  * `ChaCha20`, `Poly1305`, `ChaCha20Poly1305` : RFC 8439. Poly1305 는 26비트 조각 5개로 64비트 연산만 쓴다. 키 32, nonce 12, 태그 16바이트 고정.
  * `Aead`(공통 인터페이스), `TagMismatchException`(`BadPaddingException` 의 하위 클래스, 메시지가 실패 원인을 구분하지 않음), `SymmetricKeys`(키와 난수 생성)
  * 복호화는 태그를 상수 시간으로 비교하고, 맞을 때만 평문을 만든다.
* **`cipher` 패키지**(PLAN.md 3절 구조에 추가)
  * `CipherCore`(엔진 인터페이스), `AeadCipherCore`(AEAD 를 감싼 엔진), `CipherFactory`(변환 이름으로 엔진 생성)
  * `JqrlCipher` : `Cipher` 와 같은 메소드 구성의 파사드. `init`(여러 형태), `updateAAD`, `update`, `doFinal`(배열, 출력 버퍼), `getIV`, `getParameterSpec`, `wrap`, `unwrap`.
  * `CoreCipherSpi`, `AesGcmCipherSpi`, `ChaCha20Poly1305CipherSpi` : 같은 엔진을 `CipherSpi` 로 연결한다.
  * 입력은 `doFinal` 에서 한꺼번에 처리한다. `update` 는 빈 배열을 돌려준다.
  * 같은 키와 nonce 로 다시 암호화하는 것을 막는다. 암호화 `doFinal` 뒤에는 새 nonce 로 `init` 해야 한다.
  * 파라미터는 `AeadParameterSpec`(`spec` 패키지, 자바 6 에서도 사용 가능), `IvParameterSpec`, 자바 7 이상의 `GCMParameterSpec`(리플렉션)을 받는다. 암호화에서 파라미터가 없으면 12바이트 nonce 를 무작위로 만든다.
* **`digest.Pbkdf2`** : PBKDF2 (선택 항목). 내부 함수는 `Hmac` 이다. `char[]` 패스워드는 UTF-8 로 바꾸어 쓰고 바꾼 바이트는 지운다.
* **`JqrlProvider`** 에 `Cipher` 3종(`AES_256/GCM/NoPadding`, `AES/GCM/NoPadding`, `ChaCha20-Poly1305`)을 등록하였다.
* 테스트 37개 : `AesEngineTest`, `AeadTest`, `JqrlCipherTest`, `ProviderCipherTest`, `Pbkdf2Test`

### 검증 결과 (HJOW-Athlon)
* `mvn clean verify` 가 기본(JDK 6), `-P test-jdk8`, `-P test-jdk25` 에서 모두 성공하였다. javadoc 검사도 통과하였다. 테스트는 모두 157개이다.
  * 건너뛰는 테스트는 JDK 6 에서 9개, JDK 8 에서 5개, JDK 25 에서 0개이다. 사유는 JDK 에 내장 구현이 없거나(SHA-3, ChaCha20-Poly1305, `GCMParameterSpec`), Provider 서명 검사 때문이다.
* 알려진 값 : FIPS 197 부록 B, C(AES-128/192/256), NIST GCM 시험 벡터 13, 14, 16, RFC 8439 의 2.3.2(ChaCha20 블록), 2.5.2(Poly1305), 2.8.2(AEAD), RFC 6070, RFC 7914(PBKDF2)
* S-box 는 256가지 입력 모두를 무차별 대입으로 구한 역원과 아핀 변환으로 만든 값과 비교하였다.
* JDK 25 에서 JDK 내장 AES-GCM(nonce 8/12/16/60바이트, 태그 12~16바이트)과 ChaCha20-Poly1305 를 무작위 입력 60회씩 비교하여 모두 일치하였다. JDK 8 에서는 AES-GCM 비교가 통과하였다.
* **Oracle JDK 의 Provider 서명 검사 (HJOW-Athlon 의 JDK 6, 8 에서 확인)** : `Cipher.getInstance("AES_256/GCM/NoPadding", provider)` 가
  `java.lang.SecurityException: JCE cannot authenticate the provider JQRL` 로 거부된다. 예상대로이다. JDK 25(Azul Zulu)에서는 동작하고, 두 암호 모두 왕복과 키 감싸기가 통과하였다.
  `CoreCipherSpi` 는 같은 패키지의 테스트에서 직접 호출하여 검증하였다. 그래서 서명 검사를 하는 JVM 에서도 SPI 로직은 시험된다.

### 성능 (HJOW-Athlon, JDK 8, 1 MiB 암호화, 워밍업 후)
* AES-256-GCM 약 440 ms (약 2.3 MiB/s), ChaCha20-Poly1305 약 10 ms (약 100 MiB/s)
* AES 가 느린 이유는 표 대신 상수 시간 S-box 계산을 하기 때문이다. 큰 데이터에는 ChaCha20-Poly1305 를 권장한다. 7단계에서 정식으로 측정한다.

### 인수인계 사항
* **하이브리드 암호화(4단계)** : `CipherCore` 를 구현해 `JqrlCipher` 와 `CoreCipherSpi` 에 연결한다. `CipherFactory.create` 에 변환 이름을 추가하고, `JqrlProvider.registerCiphers` 에 등록한다.
  `CoreCipherSpi` 의 생성자는 (엔진, 모드, 패딩)이다. 하이브리드의 KDF 는 `Hkdf`, 데이터 암호화는 `AesGcm` 을 쓴다.
* **자바 6 호환** : `Cipher.updateAAD`, `CipherSpi.engineUpdateAAD`, `AEADBadTagException`, `GCMParameterSpec` 은 자바 7 이상에만 있다.
  `CoreCipherSpi.engineUpdateAAD` 는 `@Override` 없이 정의하였고, `GCMParameterSpec` 은 클래스 이름과 리플렉션으로 다룬다. 테스트에서도 `Cipher.updateAAD` 는 리플렉션으로 부른다.
* **`engineGetParameters` 는 `null`** : JDK 가 GCM 용 `AlgorithmParameters` 를 자바 7 이후에야 제공하므로 만들지 않았다. 무작위 nonce 는 `getIV()` 로 얻는다.
* **버퍼링** : AEAD 암호기는 `doFinal` 전까지 입력을 메모리에 모은다. 아주 큰 데이터는 `AesGcm.encrypt` 나 `ChaCha20Poly1305.encrypt` 에 배열째 넘기는 것과 사정이 같다.
  스트리밍 AEAD 는 1.0 범위 밖이다.
* **nonce 관리** : 무작위 12바이트 nonce 로 한 키에 2^32 번 넘게 암호화하면 안 된다. 이 내용은 `AesGcm`, `ChaCha20Poly1305` 의 javadoc 에 적었다.
* **7단계 점검 대상** : `Hmac`, `Pbkdf2` 의 키 복사본, `JqrlSecretKey` 에 넘기려고 만든 임시 배열(`SymmetricKeys.generateAesKey` 등)이 소거되는지 확인한다.
* **다음 작업** : 4단계(ML-KEM 과 하이브리드 암호화). 상수 시간 유틸(`ConstantTime.select` 등)과 `Shake`, `KeccakDigest.Sha3_256/512` 를 쓴다.

---

## 2026-12-08 : 2단계(단방향 암호화 - 해시) 완료

### 작업 내용
* **`digest` 패키지** 를 추가하였다.
  * `KeccakF1600` : Keccak-f[1600] 순열. XOR, AND, NOT, 회전만 쓰고 표 조회가 없다.
  * `KeccakSponge` : 흡수(absorb)와 짜내기(squeeze). 이어서 짜낼 수 있고, `copy()` 와 `reset()`(상태 0 으로 덮어씀)을 제공한다.
  * `KeccakDigest` : `MessageDigest` 를 직접 상속한다. 하위 클래스는 `Sha3_224`, `Sha3_256`, `Sha3_384`, `Sha3_512`, `Shake128`(이름 `SHAKE128-256`, 출력 32바이트), `Shake256`(이름 `SHAKE256-512`, 출력 64바이트)이다.
    `clone()` 을 지원한다. Provider 없이 `new KeccakDigest.Sha3_256()` 으로 쓸 수 있고, 이 객체를 바로 HMAC 에 넣을 수 있다.
  * `Shake` : 임의 길이 출력(XOF). `update` 후 `squeeze` 를 여러 번 불러 이어서 꺼낼 수 있다. 3~6단계에서 ML-KEM, ML-DSA, SLH-DSA 가 이것을 쓴다.
  * `Hmac` : RFC 2104. SHA3-224/256/384/512, SHA-1, SHA-224/256/384/512. 이름은 `HmacSHA3-256`, `SHA3-256`, `SHA-256` 등 접두사와 하이픈, 대소문자에 상관없이 받는다.
    `destroy()` 로 키에서 만든 내부 값을 지운다.
  * `Hkdf` : RFC 5869. `extract`, `expand`, `derive`.
* **`JqrlProvider`** 에 `MessageDigest` 6종을 등록하였다. 이름, `SHAKE128`/`SHAKE256` 별칭, OID(`2.16.840.1.101.3.4.2.7` ~ `.12`, `OID.` 접두사 포함)로 찾을 수 있다.
  `MessageDigest.getInstance("SHA3-256", "JQRL")` 이 동작한다.
* 테스트 : `KeccakDigestTest`, `ShakeTest`, `HmacTest`, `HkdfTest` (36개)

### 검증 결과 (HJOW-Athlon)
* `mvn clean verify` 가 기본(JDK 6), `-P test-jdk8`, `-P test-jdk25` 에서 모두 성공하였다. javadoc 검사도 통과하였다.
  * JDK 6 과 JDK 8 에서는 JDK 내장 SHA-3 비교 1개와 HMAC-SHA3 비교 1개를 건너뛴다. (내장 구현이 없다.) JDK 25 에서는 건너뛰는 테스트가 없다.
  * JDK 25 에서 SHA-3 6종과 HMAC-SHA3 4종을 무작위 입력으로 JDK 내장 구현과 비교하여 모두 같았다.
* 기대값은 파이썬 `hashlib` 과 `hmac` 으로 만들었다. 그 밖에 FIPS 202 예제 메시지, RFC 4231, RFC 5869 A.1 / A.3 벡터를 썼다.
* 율 경계 길이(율-1, 율, 율+1), 100만 개의 `a`, 400바이트 XOF 출력, 입력과 출력을 쪼개 넣고 꺼내는 경우도 확인하였다.

### 인수인계 사항
* **NIST CAVP/ACVP 벡터 파일** : 2단계에서는 넣지 않았다. 구현이 파이썬과 JDK 25 두 가지 독립 구현과 일치하므로 충분하다고 판단하였다.
  ML-KEM, ML-DSA, SLH-DSA 단계에서는 ACVP 벡터를 `src/test/resources` 에 넣는다.
* **`Mac` 엔진 미등록** : `Hmac` 은 자체 API 만 있다. Oracle JDK 의 JCE 서명 검사 때문에 `Mac` 으로 등록해도 쓸 수 없는 환경이 있다. 필요해지면 7단계에서 검토한다.
* **`MessageDigest` 직접 상속** : `KeccakDigest` 는 `MessageDigestSpi` 가 아니라 `MessageDigest` 를 상속한다. 자바 6 ~ 25 의 `MessageDigest.getInstance` 가 모두 이런 구현을 그대로 돌려준다는 것을 확인하였다.
* **SHAKE 이름** : JDK 가 쓰는 이름 `SHAKE128-256`, `SHAKE256-512` 를 따랐다. 3~6단계 내부에서 SHAKE 가 필요하면 `Shake`(XOF)를 쓴다.
* **버전** : pom 의 버전은 `0.0.1` 그대로이다. 0.1.0 은 릴리스할 때 올린다.
* **다음 작업** : 3단계(양방향 암호화 - 대칭). AES-256 블록 암호, GCM, ChaCha20-Poly1305, `CipherSpi`, `JqrlCipher` 파사드.
  `Hmac` 과 `Hkdf` 는 4단계 하이브리드 암호화에서 쓴다.

---

## 2026-12-08 : 1단계(공통 기반) 완료

### 작업 내용
* **`util` 패키지** : `Bytes`(결합, 구간 복사, XOR, 빅/리틀 엔디언), `Hex`, `Base64Codec`, `ConstantTime`, `Zeroizer`
  * `Hex` 와 `Base64Codec` 은 문자 표를 인덱스로 조회하지 않고 산술 연산만으로 변환한다. 키가 PEM 으로 바뀔 때 접근 위치가 비밀 값에 따라 달라지지 않게 하려는 것이다.
  * `Base64Codec` 디코더는 표준과 URL 안전 알파벳을 모두 받는다. 패딩은 선택이며, 공백은 무시한다.
    잘못된 문자, 잘못된 패딩, 패딩 뒤의 데이터, 마지막 문자에 남는 0 이 아닌 비트는 거부한다.
  * `ConstantTime` 은 마스크 방식(`eqMask`, `ltMask`, `rangeMask`, `select`)과 상수 시간 배열 비교를 제공한다.
    ML-KEM 의 암묵적 거부에 쓸 배열 선택(`select(mask, a, b)`)도 넣었다.
* **`asn1` 패키지** : `Der`(생성), `DerReader` / `DerValue`(해석), `Oid`, `AlgorithmIdentifier`, `SubjectPublicKeyInfo`, `PrivateKeyInfo`, `Pem`, `Asn1Exception`
  * 해석은 DER 규칙을 엄격히 따른다. 정해지지 않은 길이, 최소 길이가 아닌 길이와 INTEGER, 범위를 넘는 길이, 상위 태그, 바이트 단위가 아닌 BIT STRING 을 거부한다.
  * `PrivateKeyInfo` 는 version 0 으로만 만들고, version 0 과 1 을 읽는다. 뒤따르는 `[0]`, `[1]` 선택 요소는 읽고 버린다.
  * `Pem` 은 RFC 7468 형식이다. 본문은 64자마다 줄바꿈하고, 읽을 때는 `
` 과 앞뒤 공백을 허용한다.
* **`key` 패키지**(PLAN.md 3절 구조에 추가) : `JqrlKey`(공통 기반), `JqrlPublicKey`, `JqrlPrivateKey`, `JqrlSecretKey`
  * 인코딩 바이트는 생성할 때와 조회할 때 모두 복사한다. 비교는 상수 시간이다.
  * 개인키와 대칭키는 `Destroyable` 을 구현한다. `destroy()` 는 보관한 배열을 0 으로 덮고, 이후 `getEncoded()` 는 `IllegalStateException` 을 던진다.
  * `toString()` 은 알고리즘, 형식, 길이만 출력한다. 개인키와 대칭키의 `hashCode()` 는 비밀 값을 반영하지 않는다.
* **`provider` 패키지** : `JqrlProvider`(이름 "JQRL"). 알고리즘은 아직 등록하지 않았다.
  * `install()` 은 여러 번 불러도 안전하다. 같은 이름의 다른 Provider 가 있으면 `IllegalStateException` 을 던진다. `isInstalled()`, `uninstall()` 도 있다.
  * Provider 버전은 라이브러리 버전의 앞 두 자리(`0.1.0` 이면 `0.1`)이다.
* 각 패키지에 `package-info.java` 를 두었다.

### 검증 결과 (HJOW-Athlon)
* `mvn clean verify` 가 기본(JDK 6), `-P test-jdk8`, `-P test-jdk25` 에서 모두 성공하였다. 테스트는 84개이다.
  * JDK 6 에서는 2개를 건너뛴다. `java.util.Base64` 와의 비교(JDK 8 이상 전용)와 EC 키 인코딩 비교(JDK 6 에서 EC 키 생성기를 얻지 못함)이다.
  * JDK 8 과 JDK 25 에서는 건너뛰는 테스트가 없다.
* 컴파일 경고는 0건이다. 클래스 파일 버전은 50(Java 6)이다.
* JDK 가 만든 RSA 공개키와 개인키, EC 공개키와 개인키의 인코딩을 `SubjectPublicKeyInfo` / `PrivateKeyInfo` 로 해석한 뒤 다시 만들면 원본과 바이트 단위로 같다.
* ML-KEM-768 규격 크기(1184바이트)의 SPKI 헤더가 알려진 형태(`308204b2 300b0609608648016503040402 038204a1 00`)와 같다.
* javadoc 검사(JDK 8 `-Xdoclint:all/private -Werror`)를 통과하였다.

### 인수인계 사항
* **테스트 메소드의 javadoc** : doclint 는 `throws Exception` 이 선언된 메소드에 `@throws` 주석이 없으면 실패한다. 테스트 메소드에도 `@throws Exception` 을 적는다.
* **Provider 생성자** : 자바 6 에서는 `Provider(String, double, String)` 만 쓸 수 있다. 이 생성자는 JDK 9 이상에서 deprecated 이지만 JDK 25 에서도 동작함을 확인하였다.
  나중에 JDK 9 이상 전용 생성자로 바꿀 필요는 없다.
* **알고리즘 등록 방법** : 2단계부터는 `JqrlProvider` 생성자에서 `put("MessageDigest.SHA3-256", "클래스명")` 과
  `put("Alg.Alias.MessageDigest.별칭", "SHA3-256")` 형식으로 등록한다. 자바 6 에는 `putService` 가 없다.
* **PEM 디코딩** : `Pem.decode` 는 본문을 `Base64Codec.decode` 로 읽으므로 URL 안전 알파벳 문자도 받아 준다. RFC 7468 의 엄격한 형식 검사는 하지 않는다.
* **DER 의 제한** : 태그 번호 30 이하만 지원하고, BIT STRING 은 사용하지 않는 비트가 0 인 경우만 지원한다. 키 구조에는 충분하다.
* **OID 재확인** : 테스트에서 쓴 ML-KEM-768 `2.16.840.1.101.3.4.4.2`, ML-DSA-65 `2.16.840.1.101.3.4.3.18` 은 PLAN.md 에 적힌 대역에서 계산한 값이다.
  4, 5, 6단계에서 키 인코딩을 구현할 때 NIST CSOR 로 다시 확인한다.
* **직렬화** : 키 클래스는 `Key` 규약에 따라 `Serializable` 이다. 개인키와 대칭키를 직렬화하면 키 내용이 스트림에 기록된다. javadoc 에 이 점을 적어 두었다.
* **다음 작업** : 2단계(단방향 암호화 - 해시)를 진행한다. Keccak-f[1600] 순열, SHA3-224/256/384/512, SHAKE128/256, `MessageDigestSpi` 구현과 Provider 등록,
  HMAC-SHA3 와 HKDF, KAT 테스트가 대상이다. 상수 시간 유틸과 소거 유틸은 `util` 에 있는 것을 쓴다.

---

## 2026-12-08 : PLAN.md 에서 PC 한정 내용 분리

### 작업 내용
* PLAN.md 2.2절의 "확인된 환경"을 "환경 관련 전제"로 바꾸었다. 어느 PC 에서나 통하는 내용만 남겼다.
  * 남긴 내용 : Oracle JDK 6 의 JCE 서명 검증, 제한 정책 전제, 플랫폼 인코딩 차이
  * PC 한정 내용은 아래 "HJOW-Athlon 한정 환경 정보"로 옮겼다.
* PLAN.md 0단계의 JDK 세부 버전 표기를 일반 표기(JDK 6 / 8 / 25)로 바꾸었다.
* PLAN.md 머리말에 규칙을 추가하였다. 특정 PC 에만 해당하는 내용은 PLAN.md 에 적지 않고, HISTORY.md 에 PC 이름과 함께 적는다.
* 이전 항목의 PC 한정 내용에도 "HJOW-Athlon 한정" 표시를 달았다.

### HJOW-Athlon 한정 환경 정보
> 아래 내용은 PC **HJOW-Athlon** 에만 해당한다. 다른 PC 에서는 다를 수 있다.

* 설치된 JDK
  * `C:\Program Files\Java\jdk1.6.0_45` : Oracle JDK 6. JCE 정책은 기본값(제한 정책)이다.
  * `C:\Program Files\Java\jdk1.7.0_80`
  * `C:\Program Files\Java\jdk1.8.0_202`
  * `C:\Program Files\Java\zuu25` : Azul Zulu JDK 25 (25+36-LTS)
* 시스템 기본 `JAVA_HOME` 은 Azul Zulu JDK 25 를 가리킨다.
  * AGENTS.md 에 따라 Maven 은 JDK 8 로 구동해야 하므로, 빌드할 때 `JAVA_HOME` 을 JDK 8 로 바꾼다.
  * JDK 25 로 구동해도 빌드는 성공하였다.
* Maven : `C:\Tools\Maven` (3.8.9). 플랫폼 기본 인코딩은 MS949 이다.
* 로컬 Maven 저장소는 `H:/Libraries/Maven` 이다. `C:\Tools\Maven\conf\settings.xml` 에 지정되어 있다.
* pom.xml 의 `jdk25.home` 기본값 `C:/Program Files/Java/zuu25` 는 이 PC 의 경로이다.
  * 다른 PC 에서는 `-Djdk25.home=...` 이나 settings.xml 로 바꾸어야 한다.

---

## 2026-12-08 : 결정 사항 확정 및 0단계(빌드 기반 정비) 완료

### 결정 사항 (PLAN.md 9절)
* JUnit 4 사용을 허용한다. test 범위에서만 쓴다.
* ChaCha20-Poly1305 는 선택이 아니라 필수로 구현한다.
* Oracle JCE 코드서명 인증서는 보류한다. 라이선스 조사가 필요하다.
* 패키지명은 `org.duckdns.hjow.jqrl` 로 한다.
* 라이선스는 Apache License 2.0 으로 한다.
* 그 밖의 항목(암호문 형식, SLH-DSA 12종)과 환경 문제 1~5 는 권장안대로 진행한다.

### 작업 내용
* **소스 구조** : Maven 표준 구조로 바꾸었다.
  * pom 의 `sourceDirectory` 를 제거하였다.
  * `.classpath` 를 `src/main/java`, `src/main/resources`, `src/test/java`, `src/test/resources` 로 재작성하였다. 리소스 폴더는 optional 로 지정하였다.
  * Eclipse 프로젝트 인코딩을 UTF-8 로 지정하였다. (`.settings/org.eclipse.core.resources.prefs`)
* **pom.xml** 을 정비하였다.
  * 인코딩을 UTF-8 로 지정하였다.
  * 컴파일은 JDK 6 의 `javac` 를 fork 하여 수행한다. (`maven-compiler-plugin` 3.8.1, `-Xlint:all,-path`)
  * 테스트는 Surefire 2.22.2 로 한다. `jvm` 설정으로 기본 JDK 6 에서 실행하고, 프로파일 `test-jdk8` / `test-jdk25` 로 바꿀 수 있다.
  * javadoc 누락은 antrun 으로 검사한다. verify 단계에서 JDK 8 `javac -Xdoclint:all/private -Werror` 를 main 과 test 소스에 실행한다.
  * API 문서는 `mvn javadoc:javadoc` 으로 생성한다. JDK 8 javadoc 을 사용한다.
  * 라이선스 정보를 넣고, JAR 의 `META-INF` 에 LICENSE 와 NOTICE 를 포함하였다.
* **라이선스 파일** : LICENSE(apache.org 원문, Maven 동봉본과 동일함을 확인)와 NOTICE 를 추가하였다.
* **최소 소스** : 빌드 검증을 위해 추가하였다.
  * `org.duckdns.hjow.jqrl.Jqrl` : 이름과 버전을 제공한다. 버전은 필터링된 `jqrl.properties` 에서 읽는다.
  * `JqrlTest`
  * `RuntimeEnvironmentTest` : 실제 실행 JDK 가 설정과 같은지 검증한다.
* **README.md** 를 작성하였다. 빌드 방법, JDK 경로 변경, 자동 검사 항목, IDE 참고 사항을 담았다.

### 검증 결과
* 검증 PC : HJOW-Athlon
* `mvn clean verify` 는 경고 없이 성공한다.
  * 기본, `-P test-jdk8`, `-P test-jdk25` 모두 성공하였다.
  * 실행 JVM 이 각각 1.6.0_45, 1.8.0_202, 25 임을 Surefire 리포트로 확인하였다.
* 결과물 클래스 파일은 버전 50(Java 6)이다.
* 실패해야 하는 경우도 확인하였다. 검증에는 임시 복사본을 사용하였다.
  * `java.util.Objects`(자바 7)를 쓰면 컴파일 단계에서 실패한다. JDK 6 javac 가 실제로 사용됨을 뜻한다.
  * main 소스 private 필드의 javadoc 누락, test 소스 메소드의 javadoc 누락은 verify 단계에서 실패한다.
* Maven 을 JDK 25 로 구동해도 빌드가 성공한다. (HJOW-Athlon 에서 확인) 다만 AGENTS.md 에 따라 JDK 8 구동을 권장한다.

### 인수인계 사항
* **javadoc 검사의 한계** : JDK 8 doclint 는 컴파일러가 만드는 기본 생성자의 주석 누락을 잡지 못한다.
  * 따라서 모든 클래스에 생성자를 명시적으로 작성하고 javadoc 을 단다.
  * 유틸 클래스는 private 생성자로 만든다.
* **javadoc 도구의 한계** : `maven-javadoc-plugin` 의 doclint(JDK 8 javadoc)는 주석이 아예 없는 멤버를 경고하지 않는다.
  * 그래서 javadoc 검사를 javac doclint 로 바꾸었다. javadoc 플러그인은 문서 생성 용도로만 쓴다.
* **소스 파일 헤더** : Apache License 2.0 표준 헤더(영문)를 둔다.
  * 법적 고지문이므로 번역하지 않고 원문을 유지한다. 그 밖의 주석은 한국어로 작성한다.
* **IDE 의 1.6 미지원** : VS Code Java 확장(최신 Eclipse JDT)은 1.6 컴파일 수준을 지원하지 않는다.
  * 그래서 "Compiling for Java version '1.6' is no longer supported" 진단이 표시된다.
  * Maven 빌드가 기준이다. 필요하면 IDE 쪽 설정만 따로 조정한다.
* **상호운용성 테스트** : JDK 25 전용 비교 테스트도 JDK 6 으로 컴파일되어야 한다.
  * JDK 알고리즘은 `KeyPairGenerator.getInstance("ML-KEM")` 처럼 이름으로만 조회한다.
  * 해당 알고리즘이 없으면 `Assume` 으로 건너뛴다.
* **로컬 Maven 저장소 (HJOW-Athlon 한정)** : `H:/Libraries/Maven` 이다. (Maven conf/settings.xml)
* **다음 작업** : 1단계(공통 기반)를 진행한다. 대상은 `util`, `asn1`, `JqrlProvider` 골격, 키 클래스 규약이다.

---

## 2026-12-08 : 진행 계획 수립

### 작업 내용
* AGENTS.md 를 분석하여 PLAN.md 를 작성하였다.
  * 목표 알고리즘
    * 단방향 : SHA-3 / SHAKE
    * 대칭 : AES-256-GCM (선택 : ChaCha20-Poly1305)
    * 비대칭 : ML-KEM + 하이브리드 암호화, ML-DSA, SLH-DSA
  * 단계 : 0~8단계로 나누었다. 버전 계획은 0.1.0 부터 1.0.0 까지이다.
* 소스 코드는 아직 없다. pom.xml 등 빌드 설정도 수정하지 않았다.

### 환경 확인 결과 (HJOW-Athlon 한정)
* JDK 1.6.0_45 (Oracle), JDK 1.7.0_80, JDK 1.8.0_202 가 설치되어 있다.
* `C:\Program Files\Java\zuu25` 에는 Azul Zulu JDK 25 가 설치되어 있다. 현재 기본 `JAVA_HOME` 이 이 JDK 를 가리킨다.
* Maven 은 3.8.9 이다. JDK 8 로 구동하면 플랫폼 인코딩이 MS949 로 잡힌다.

### 인수인계 사항
* **pom.xml 소스 경로 문제**
  * pom 은 `<sourceDirectory>src</sourceDirectory>` 로 되어 있다. Eclipse `.classpath` 는 `src` 와 `src/main/java` 를 중첩 등록한다.
  * 이 상태로 `src/main/java` 아래에 소스를 두면 패키지가 `main.java....` 로 잘못 잡힌다. `target/classes/main/java` 가 그 흔적이다.
  * 0단계에서 Maven 표준 구조로 정리해야 한다.
* **JCE 코드서명 제약**
  * JDK 1.6.0_45 는 Oracle JDK 이다. Oracle JDK 에서는 서명되지 않은 Provider 의 `Cipher`, `Mac` 등을 쓸 수 없다.
  * 그래서 `Cipher` 호환은 Provider 등록(CipherSpi)과 자체 파사드(`JqrlCipher`)를 함께 제공하기로 계획하였다. 상세 내용은 PLAN.md 2.3절에 있다.
* **AES 직접 구현**
  * JDK 6 의 기본 정책은 AES 키를 128비트로 제한하고, GCM 모드도 없다.
  * 따라서 AES-256-GCM 은 순수 자바로 직접 구현해야 한다.
* **다음 작업**
  * PLAN.md 9절 "결정 필요 사항"을 사용자에게 확인받는다. JUnit 허용 여부, 대칭 알고리즘 범위, 코드서명 인증서, 암호문 형식, SLH-DSA 범위, 패키지명, 라이선스가 대상이다.
  * 확인 후 0단계(빌드 기반 정비)를 진행한다.
