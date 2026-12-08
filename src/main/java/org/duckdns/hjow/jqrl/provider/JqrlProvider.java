/*
 * Copyright 2026 HJOW
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.duckdns.hjow.jqrl.provider;

import java.security.Provider;
import java.security.Security;

import org.duckdns.hjow.jqrl.Jqrl;

/**
 * JQRL 의 JCA(Java Cryptography Architecture) Provider 이다. 이름은 {@code "JQRL"} 이다.
 * <p>
 * 이 Provider 에 등록된 알고리즘은 {@code MessageDigest}, {@code Signature}, {@code KeyPairGenerator},
 * {@code KeyFactory} 같은 자바 표준 API 에서 이름으로 꺼내 쓸 수 있다. 알고리즘은 단계별로 추가된다.
 * 현재 등록된 알고리즘은 다음과 같다.
 * </p>
 * <ul>
 * <li>{@code MessageDigest} : {@code SHA3-224}, {@code SHA3-256}, {@code SHA3-384}, {@code SHA3-512},
 *     {@code SHAKE128-256}(별칭 {@code SHAKE128}), {@code SHAKE256-512}(별칭 {@code SHAKE256}). OID 이름으로도 찾을 수 있다.</li>
 * <li>{@code Cipher} : {@code AES_256/GCM/NoPadding}(별칭 {@code AES/GCM/NoPadding}), {@code ChaCha20-Poly1305}.
 *     Oracle JDK 는 서명되지 않은 Provider 의 {@code Cipher} 를 거부하므로, 그런 JVM 에서는
 *     {@code org.duckdns.hjow.jqrl.cipher.JqrlCipher} 를 쓴다.</li>
 * <li>{@code KeyPairGenerator}, {@code KeyFactory} : {@code ML-KEM}(범용, 기본 ML-KEM-768), {@code ML-KEM-512}, {@code ML-KEM-768},
 *     {@code ML-KEM-1024}. OID 이름으로도 찾을 수 있다. 키 객체는 X.509 / PKCS#8 인코딩이다.</li>
 * <li>{@code Cipher}(하이브리드 비대칭 암호화) : {@code ML-KEM-768/AES-256-GCM/NoPadding} 처럼 KEM 과 AEAD 이름을 이은 이름.
 *     KEM 은 {@code ML-KEM-512}, {@code ML-KEM-768}, {@code ML-KEM-1024}, {@code ML-KEM}(키를 따름), AEAD 는 {@code AES-256-GCM},
 *     {@code ChaCha20-Poly1305} 이다.</li>
 * <li>{@code Signature}, {@code KeyPairGenerator}, {@code KeyFactory}(ML-DSA) : {@code ML-DSA}(범용, 기본 ML-DSA-65), {@code ML-DSA-44},
 *     {@code ML-DSA-65}, {@code ML-DSA-87}. OID 이름으로도 찾을 수 있다.</li>
 * <li>{@code Signature}, {@code KeyPairGenerator}, {@code KeyFactory}(SLH-DSA) : {@code SLH-DSA}(범용, 기본 SLH-DSA-SHA2-128s)와
 *     {@code SLH-DSA-SHA2-128s} ~ {@code SLH-DSA-SHAKE-256f} 12종. OID 이름으로도 찾을 수 있다.</li>
 * </ul>
 * <p>
 * 등록 방법은 두 가지이다.
 * </p>
 * <ol>
 * <li>코드에서 등록 : {@link #install()} 을 호출한다. (내부에서 {@link Security#addProvider(Provider)} 를 사용한다.)
 *     {@link Security#addProvider(Provider)} 를 직접 불러도 같다.</li>
 * <li>JVM 설정 파일에 등록 : {@code java.security} 파일에 {@code security.provider.N=org.duckdns.hjow.jqrl.provider.JqrlProvider}
 *     를 추가한다. 이때 JQRL JAR 은 JVM 의 확장 클래스 경로나 시스템 클래스 경로에서 찾을 수 있어야 한다.</li>
 * </ol>
 * <p>사용 예 :</p>
 * <pre>
 * JqrlProvider.install();                                       // 한 번만 등록하면 된다 (여러 번 불러도 안전)
 * Provider p = Security.getProvider("JQRL");
 * MessageDigest md = MessageDigest.getInstance("SHA3-256", "JQRL");
 * </pre>
 * <p>
 * 참고 : Oracle JDK 는 {@code Cipher}, {@code Mac} 같은 {@code javax.crypto} 엔진에 쓰는 Provider 에 Oracle 의 코드서명을 요구한다.
 * 서명하지 않은 JQRL 은 그런 JDK 에서 {@code Cipher} 경로를 쓸 수 없으므로 자체 파사드 클래스를 함께 제공할 예정이다.
 * </p>
 */
public final class JqrlProvider extends Provider {

    /**
     * 직렬화 버전 번호이다.
     */
    private static final long serialVersionUID = 1L;

    /**
     * Provider 의 이름이다. {@code getInstance(알고리즘, "JQRL")} 처럼 이름으로 지정할 때 쓴다. 값은 {@code "JQRL"} 이다.
     */
    public static final String PROVIDER_NAME = Jqrl.NAME;

    /**
     * Provider 의 설명 문자열이다. {@link Provider#getInfo()} 가 반환한다.
     */
    private static final String INFO = "JQRL (Java - Quantum Resistance Library) Provider";

    /**
     * Provider 객체를 만든다. 보통은 {@link #install()} 로 등록하면 되므로 직접 만들 일은 적다.
     * <p>버전은 라이브러리 버전({@link Jqrl#getVersion()})의 앞 두 자리(예 : {@code 0.1})이다.</p>
     */
    public JqrlProvider() {
        super(PROVIDER_NAME, versionNumber(Jqrl.getVersion()), INFO);
        registerDigests();
        registerCiphers();
        registerKem();
        registerHybrid();
        registerMlDsa();
        registerSlhDsa();
    }

    /**
     * SLH-DSA 의 {@code Signature}, {@code KeyPairGenerator}, {@code KeyFactory} 를 등록한다.
     * 12종의 파라미터 셋 이름은 해당 셋 전용이고, {@code SLH-DSA} 는 모든 셋을 받는 범용이다.
     * OID({@code 2.16.840.1.101.3.4.3.20} ~ {@code .31}) 별칭도 등록한다.
     */
    private void registerSlhDsa() {
        String sig = "org.duckdns.hjow.jqrl.sign.slhdsa.SlhDsaSignature$";
        String gen = "org.duckdns.hjow.jqrl.sign.slhdsa.SlhDsaKeyPairGenerator$";
        String fac = "org.duckdns.hjow.jqrl.sign.slhdsa.SlhDsaKeyFactory$";
        put("Signature.SLH-DSA", sig + "Default");
        put("KeyPairGenerator.SLH-DSA", gen + "Default");
        put("KeyFactory.SLH-DSA", fac + "Default");
        String[] families = {"SHA2", "SHAKE"};
        String[] familyClass = {"Sha2", "Shake"};
        String[] securities = {"128", "192", "256"};
        String[] variants = {"s", "f"};
        String[] engines = {"Signature", "KeyPairGenerator", "KeyFactory"};
        String[] prefixes = {sig, gen, fac};
        int oid = 20;
        for (int f = 0; f < families.length; f++) {
            for (int s = 0; s < securities.length; s++) {
                for (int v = 0; v < variants.length; v++) {
                    String name = "SLH-DSA-" + families[f] + "-" + securities[s] + variants[v];
                    String cls = familyClass[f] + "_" + securities[s] + variants[v];
                    String oidText = "2.16.840.1.101.3.4.3." + oid;
                    for (int e = 0; e < engines.length; e++) {
                        put(engines[e] + "." + name, prefixes[e] + cls);
                        put("Alg.Alias." + engines[e] + "." + oidText, name);
                        put("Alg.Alias." + engines[e] + ".OID." + oidText, name);
                    }
                    oid++;
                }
            }
        }
    }

    /**
     * ML-DSA 의 {@code Signature}, {@code KeyPairGenerator}, {@code KeyFactory} 를 등록한다.
     * 이름 {@code ML-DSA-44/65/87} 은 해당 셋 전용이고, {@code ML-DSA} 는 모든 셋을 받는 범용이다.
     * OID({@code 2.16.840.1.101.3.4.3.17} ~ {@code .19}) 별칭도 등록한다.
     */
    private void registerMlDsa() {
        String sig = "org.duckdns.hjow.jqrl.sign.mldsa.MlDsaSignature$";
        String gen = "org.duckdns.hjow.jqrl.sign.mldsa.MlDsaKeyPairGenerator$";
        String fac = "org.duckdns.hjow.jqrl.sign.mldsa.MlDsaKeyFactory$";
        put("Signature.ML-DSA", sig + "Default");
        put("KeyPairGenerator.ML-DSA", gen + "Default");
        put("KeyFactory.ML-DSA", fac + "Default");
        String[] names = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};
        String[] oids = {"2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.19"};
        for (int i = 0; i < names.length; i++) {
            String cls = "MlDsa" + names[i].substring(7);
            put("Signature." + names[i], sig + cls);
            put("KeyPairGenerator." + names[i], gen + cls);
            put("KeyFactory." + names[i], fac + cls);
            String[] engines = {"Signature", "KeyPairGenerator", "KeyFactory"};
            for (int e = 0; e < engines.length; e++) {
                put("Alg.Alias." + engines[e] + "." + oids[i], names[i]);
                put("Alg.Alias." + engines[e] + ".OID." + oids[i], names[i]);
            }
        }
    }

    /**
     * 하이브리드 비대칭 암호화를 {@code Cipher} 엔진으로 등록한다. (ML-KEM 3종과 범용 × AES-256-GCM, ChaCha20-Poly1305)
     * 변환 이름은 JDK 규칙에 맞게 {@code ML-KEM-768/AES-256-GCM/NoPadding} 형태이다.
     */
    private void registerHybrid() {
        String base = "org.duckdns.hjow.jqrl.hybrid.HybridCipherSpi$";
        String[] kems = {"ML-KEM", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"};
        String[] classPrefix = {"Any", "MlKem512", "MlKem768", "MlKem1024"};
        String[] aeads = {"AES-256-GCM", "ChaCha20-Poly1305"};
        String[] classSuffix = {"Aes", "ChaCha"};
        for (int i = 0; i < kems.length; i++) {
            for (int j = 0; j < aeads.length; j++) {
                String name = "Cipher." + kems[i] + "/" + aeads[j] + "/NoPadding";
                put(name, base + classPrefix[i] + classSuffix[j]);
                put(name + " SupportedKeyFormats", "X.509 PKCS#8");
            }
        }
    }

    /**
     * ML-KEM 의 {@code KeyPairGenerator} 와 {@code KeyFactory} 를 등록한다.
     * 이름 {@code ML-KEM-512/768/1024} 는 해당 셋 전용이고, {@code ML-KEM} 은 모든 셋을 받는 범용이다.
     * OID({@code 2.16.840.1.101.3.4.4.1} ~ {@code .3}) 별칭도 등록한다.
     */
    private void registerKem() {
        String gen = "org.duckdns.hjow.jqrl.kem.MlKemKeyPairGenerator$";
        String fac = "org.duckdns.hjow.jqrl.kem.MlKemKeyFactory$";
        put("KeyPairGenerator.ML-KEM", gen + "Default");
        put("KeyFactory.ML-KEM", fac + "Default");
        String[] names = {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"};
        String[] classes = {"MlKem512", "MlKem768", "MlKem1024"};
        String[] oids = {"2.16.840.1.101.3.4.4.1", "2.16.840.1.101.3.4.4.2", "2.16.840.1.101.3.4.4.3"};
        for (int i = 0; i < names.length; i++) {
            put("KeyPairGenerator." + names[i], gen + classes[i]);
            put("KeyFactory." + names[i], fac + classes[i]);
            put("Alg.Alias.KeyPairGenerator." + oids[i], names[i]);
            put("Alg.Alias.KeyPairGenerator.OID." + oids[i], names[i]);
            put("Alg.Alias.KeyFactory." + oids[i], names[i]);
            put("Alg.Alias.KeyFactory.OID." + oids[i], names[i]);
        }
    }

    /**
     * 대칭 암호(AES-256-GCM, ChaCha20-Poly1305)를 {@code Cipher} 엔진으로 등록한다.
     * 주의 : Oracle JDK 는 서명되지 않은 Provider 의 {@code Cipher} 를 거부한다. 그런 JVM 에서는 {@code JqrlCipher} 를 쓴다.
     */
    private void registerCiphers() {
        String aes = "org.duckdns.hjow.jqrl.cipher.AesGcmCipherSpi";
        put("Cipher.AES_256/GCM/NoPadding", aes);
        put("Cipher.AES/GCM/NoPadding", aes);
        put("Cipher.AES_256/GCM/NoPadding SupportedKeyFormats", "RAW");
        put("Cipher.AES/GCM/NoPadding SupportedKeyFormats", "RAW");
        put("Cipher.ChaCha20-Poly1305", "org.duckdns.hjow.jqrl.cipher.ChaCha20Poly1305CipherSpi");
        put("Cipher.ChaCha20-Poly1305 SupportedKeyFormats", "RAW");
    }

    /**
     * 해시 알고리즘(SHA-3, SHAKE)을 {@code MessageDigest} 엔진으로 등록한다.
     * 이름 외에 OID({@code 2.16.840.1.101.3.4.2.x}) 별칭도 함께 등록하여 {@code OID.} 접두사 유무와 상관없이 찾을 수 있다.
     */
    private void registerDigests() {
        String base = "org.duckdns.hjow.jqrl.digest.KeccakDigest$";
        registerDigest("SHA3-224", base + "Sha3_224", "2.16.840.1.101.3.4.2.7");
        registerDigest("SHA3-256", base + "Sha3_256", "2.16.840.1.101.3.4.2.8");
        registerDigest("SHA3-384", base + "Sha3_384", "2.16.840.1.101.3.4.2.9");
        registerDigest("SHA3-512", base + "Sha3_512", "2.16.840.1.101.3.4.2.10");
        registerDigest("SHAKE128-256", base + "Shake128", "2.16.840.1.101.3.4.2.11");
        registerDigest("SHAKE256-512", base + "Shake256", "2.16.840.1.101.3.4.2.12");
        put("Alg.Alias.MessageDigest.SHAKE128", "SHAKE128-256");
        put("Alg.Alias.MessageDigest.SHAKE256", "SHAKE256-512");
    }

    /**
     * {@code MessageDigest} 알고리즘 하나를 이름과 OID 별칭으로 등록한다.
     *
     * @param name 알고리즘 이름
     * @param className 구현 클래스의 이름
     * @param oid 점으로 구분한 OID 문자열
     */
    private void registerDigest(String name, String className, String oid) {
        put("MessageDigest." + name, className);
        put("Alg.Alias.MessageDigest." + oid, name);
        put("Alg.Alias.MessageDigest.OID." + oid, name);
    }

    /**
     * JQRL Provider 를 자바 보안 시스템에 등록한다. 이미 등록되어 있으면 아무것도 하지 않고 등록된 객체를 반환한다.
     * <p>보안 관리자(SecurityManager)가 있으면 {@code SecurityPermission("insertProvider.JQRL")} 권한이 필요하다.</p>
     *
     * @return 등록된 Provider 객체
     * @throws IllegalStateException {@code "JQRL"} 이라는 이름으로 JQRL 이 아닌 다른 Provider 가 이미 등록된 경우
     */
    public static synchronized Provider install() {
        Provider existing = Security.getProvider(PROVIDER_NAME);
        if (existing == null) {
            Security.addProvider(new JqrlProvider());
            existing = Security.getProvider(PROVIDER_NAME);
        }
        if (!(existing instanceof JqrlProvider)) {
            throw new IllegalStateException("\"" + PROVIDER_NAME + "\" 이름으로 다른 Provider 가 이미 등록되어 있다.");
        }
        return existing;
    }

    /**
     * JQRL Provider 가 자바 보안 시스템에 등록되어 있는지 확인한다.
     *
     * @return {@code "JQRL"} 이름의 JQRL Provider 가 등록되어 있으면 {@code true}
     */
    public static boolean isInstalled() {
        return Security.getProvider(PROVIDER_NAME) instanceof JqrlProvider;
    }

    /**
     * JQRL Provider 의 등록을 해제한다. 등록되어 있지 않으면 아무것도 하지 않는다.
     * <p>주로 테스트에서 등록 상태를 되돌릴 때 쓴다.</p>
     */
    public static synchronized void uninstall() {
        if (isInstalled()) {
            Security.removeProvider(PROVIDER_NAME);
        }
    }

    /**
     * 버전 문자열에서 {@code 주.부} 형태의 실수 버전 번호를 만든다.
     *
     * @param version 버전 문자열 (예 : {@code "0.1.0"}, {@code "0.0.1-SNAPSHOT"})
     * @return {@code 주.부} 에 해당하는 값 (예 : {@code 0.1}). 해석할 수 없으면 {@code 0.0}
     */
    static double versionNumber(String version) {
        int first = version.indexOf('.');
        if (first < 0) {
            return parseOrZero(version);
        }
        int second = version.indexOf('.', first + 1);
        return parseOrZero(second < 0 ? version : version.substring(0, second));
    }

    /**
     * 숫자 앞부분(숫자와 점)만 실수로 해석한다.
     *
     * @param text 해석할 문자열
     * @return 해석한 값. 실패하면 {@code 0.0}
     */
    private static double parseOrZero(String text) {
        int end = 0;
        while (end < text.length() && (Character.isDigit(text.charAt(end)) || text.charAt(end) == '.')) {
            end++;
        }
        try {
            return Double.parseDouble(text.substring(0, end));
        } catch (NumberFormatException e) {
            return 0.0;
        }
    }
}
