# JQRL

Java - Quantum Resistance encrypting Library (자바 양자 내성 암호 라이브러리)

구 버전의 자바 런타임 (자바 6 이상) 에서 양자 내성 암호화를 이용할 수 있도록 하기 위한 라이브러리입니다.
외부 런타임 의존성이 없는 단일 JAR 로 제공합니다. (Maven 추후 배포 예정)
자바 표준 암호 API(`MessageDigest`, `Signature`, `KeyPairGenerator`, `Cipher` 등) 혹은 이와 유사하게 이용할 수 있도록 개발되었습니다.

## 참고 사항

Maven 을 이용해 빌드하며, Maven Central 배포 등을 위해, 빌드 시에는 JDK 1.8 이 필요합니다.    
Maven 은 3.8 버전을 사용합니다.
    
이 프로젝트는 AI 를 적극 사용하여 개발됩니다.
    
## 참고 사항 (이후는 AI 작성)

> **안정화 단계 (0.9.0)** : 빌드 기반과 공통 기반(바이트 유틸, DER/PEM 키 인코딩, 키 클래스 규약, Provider 골격)과 해시(SHA-3, SHAKE, HMAC, HKDF), 대칭 암호(AES-256-GCM, ChaCha20-Poly1305), 키 캡슐화(ML-KEM)와 하이브리드 비대칭 암호화, 전자서명(ML-DSA, SLH-DSA)까지 갖추어져 있다. 안정화 점검을 마쳤고(`docs/SECURITY.md`, `docs/PERFORMANCE.md`), 정식 문서화와 배포 준비가 남아 있다.
> 진행 상황은 [PLAN.md](PLAN.md), 작업 이력은 [HISTORY.md](HISTORY.md) 를 참고한다.

## 지원 예정 알고리즘

| 구분 | 알고리즘 | 규격 |
|---|---|---|
| 단방향 (해시) | SHA3-224/256/384/512, SHAKE128/256 | FIPS 202 |
| 양방향 (대칭) | AES-256-GCM, ChaCha20-Poly1305 | FIPS 197, SP 800-38D, RFC 8439 |
| 비대칭 (키 캡슐화 / 암호화) | ML-KEM-512/768/1024, ML-KEM 기반 하이브리드 암호화 | FIPS 203 |
| 비대칭 (전자서명) | ML-DSA-44/65/87, SLH-DSA (12종 파라미터 셋) | FIPS 204, FIPS 205 |

## 빌드

### 필요한 도구

| 도구 | 용도 | 기본 경로 |
|---|---|---|
| JDK 6 | 컴파일, 기본 테스트 실행 | `C:/Program Files/Java/jdk1.6.0_45` |
| JDK 8 | Maven 구동, javadoc 검사, API 문서 생성, JDK 8 테스트 | `C:/Program Files/Java/jdk1.8.0_202` |
| JDK 25 | (선택) JDK 25 테스트. JDK 내장 SHA3, ML-KEM, ML-DSA 와의 상호운용성 테스트에 사용 | `C:/Program Files/Java/zuu25` |
| Maven 3.8 이상 | 빌드 | `C:/Tools/Maven` |

### 명령

Maven 은 JDK 8 로 구동한다. 아래 예시는 Windows 명령 프롬프트 기준이다.

```bat
set JAVA_HOME=C:\Program Files\Java\jdk1.8.0_202

rem 컴파일(JDK 6) + 테스트(JDK 6) + JAR 생성 + javadoc 검사
mvn clean verify

rem 테스트를 JDK 8 / JDK 25 에서 실행
mvn clean verify -P test-jdk8
mvn clean verify -P test-jdk25

rem API 문서 생성 (결과 : target/site/apidocs)
mvn javadoc:javadoc
```

결과 JAR 은 `target/jqrl-<버전>.jar` 에 생성된다.

### JDK 경로가 다른 경우

명령행에서 바꾼다.

```bat
mvn clean verify -Djdk6.home="D:/jdk/jdk1.6.0_45" -Djdk8.home="D:/jdk/jdk1.8.0_202"
```

매번 지정하기 번거로우면 `~/.m2/settings.xml` 에 프로파일을 만들어 `jdk6.home`, `jdk8.home`, `jdk25.home` 속성을 지정한다.

### 빌드가 자동으로 검사하는 것

* **자바 6 호환성** : 컴파일은 JDK 6 의 `javac` 로 한다.
  * 자바 7 이상에서 추가된 문법이나 API(`java.util.Objects` 등)를 쓰면 컴파일 단계에서 실패한다.
* **javadoc 누락** : `verify` 단계에서 JDK 8 `javac` 의 `-Xdoclint:all/private` 로 main 과 test 소스를 모두 검사한다.
  * private 멤버까지 포함해, 주석이 없거나 `@param` / `@return` / `@throws` 가 빠지면 실패한다.
  * 기본 생성자에 대한 주석 누락은 검사하지 못한다. 그래서 생성자는 항상 명시적으로 작성하고 주석을 단다.
* **테스트 실행 JDK** : `RuntimeEnvironmentTest` 가 설정한 JDK 에서 실제로 테스트가 돌았는지 확인한다.

### IDE 사용 시 참고

* 최신 Eclipse JDT 와 VS Code Java 확장은 컴파일 수준 1.6 을 지원하지 않는다. 그래서 IDE 에 "Compiling for Java version '1.6' is no longer supported" 오류가 표시될 수 있다.
* 자바 6 호환성의 기준은 Maven 빌드 결과이다.

## 라이선스

[Apache License 2.0](LICENSE) 을 따른다. 저작권 고지는 [NOTICE](NOTICE) 를 참고한다.
