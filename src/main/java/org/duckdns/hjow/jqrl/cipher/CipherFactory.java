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
package org.duckdns.hjow.jqrl.cipher;

import java.security.NoSuchAlgorithmException;
import java.util.Locale;

/**
 * 변환 이름으로 {@link CipherCore} 엔진을 만드는 공장이다. {@link JqrlCipher} 가 쓴다.
 * <p>
 * 이름은 대소문자와 {@code -}, {@code _} 를 구분하지 않는다. 지원하는 이름은 다음과 같다.
 * </p>
 * <ul>
 * <li>AES-256-GCM : {@code AES_256/GCM/NoPadding}, {@code AES/GCM/NoPadding}, {@code AES-256-GCM}</li>
 * <li>ChaCha20-Poly1305 : {@code ChaCha20-Poly1305}, {@code ChaCha20-Poly1305/None/NoPadding}</li>
 * <li>하이브리드 비대칭 암호화 : {@code ML-KEM-768/AES-256-GCM}, {@code ML-KEM-768/ChaCha20-Poly1305} 처럼 KEM 이름과 AEAD 이름을
 *     {@code /} 로 잇는다. KEM 이름은 {@code ML-KEM-512}, {@code ML-KEM-768}, {@code ML-KEM-1024}, {@code ML-KEM}(키를 따름)이다.
 *     끝에 {@code /NoPadding} 을 붙여도 된다.</li>
 * </ul>
 */
public final class CipherFactory {

    /**
     * 인스턴스를 만들 수 없다. 정적 메소드만 쓴다.
     */
    private CipherFactory() {
    }

    /**
     * 변환 이름으로 엔진을 만든다.
     *
     * @param transformation 변환 이름
     * @return 새 엔진 (초기화 전 상태)
     * @throws NoSuchAlgorithmException 지원하지 않는 이름인 경우
     */
    public static CipherCore create(String transformation) throws NoSuchAlgorithmException {
        if (transformation == null) {
            throw new NoSuchAlgorithmException("변환 이름이 null 이다.");
        }
        String name = transformation.toUpperCase(Locale.ENGLISH).replace("-", "").replace("_", "");
        if ("AES256/GCM/NOPADDING".equals(name) || "AES/GCM/NOPADDING".equals(name) || "AES256GCM".equals(name)
                || "AES256/GCM".equals(name)) {
            return AesGcmCipherSpi.newCore();
        }
        if ("CHACHA20POLY1305".equals(name) || "CHACHA20POLY1305/NONE/NOPADDING".equals(name)) {
            return ChaCha20Poly1305CipherSpi.newCore();
        }
        CipherCore hybrid = org.duckdns.hjow.jqrl.hybrid.HybridCipherSpi.createCore(name);
        if (hybrid != null) {
            return hybrid;
        }
        throw new NoSuchAlgorithmException("지원하지 않는 변환이다 : " + transformation);
    }
}
