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

/**
 * {@code ChaCha20-Poly1305} (RFC 8439) 의 {@code Cipher} SPI 이다.
 * JQRL Provider 에 {@code "ChaCha20-Poly1305"} 이름으로 등록되어 있다.
 * <p>
 * 키는 알고리즘 이름이 {@code "ChaCha20"} 인 32바이트 키이다. nonce 는 12바이트이고, 파라미터는
 * {@code IvParameterSpec} 또는 {@link org.duckdns.hjow.jqrl.spec.AeadParameterSpec}(태그 128비트)으로 준다.
 * 파라미터 없이 암호화 모드로 초기화하면 12바이트 nonce 를 무작위로 만들고, {@code Cipher.getIV()} 로 알려 준다.
 * </p>
 * <pre>
 * Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305", "JQRL");   // 서명 검사를 하지 않는 JVM
 * cipher.init(Cipher.ENCRYPT_MODE, key);
 * byte[] nonce = cipher.getIV();
 * byte[] sealed = cipher.doFinal(plaintext);
 * </pre>
 */
public final class ChaCha20Poly1305CipherSpi extends CoreCipherSpi {

    /**
     * 변환 이름이다.
     */
    static final String TRANSFORMATION = "ChaCha20-Poly1305";

    /**
     * Provider 가 부르는 기본 생성자이다. 직접 쓸 일은 거의 없다.
     */
    public ChaCha20Poly1305CipherSpi() {
        super(newCore(), "None", "NoPadding");
    }

    /**
     * 새 엔진을 만든다.
     *
     * @return ChaCha20-Poly1305 엔진
     */
    static CipherCore newCore() {
        return new AeadCipherCore(new org.duckdns.hjow.jqrl.symmetric.ChaCha20Poly1305(), TRANSFORMATION, 0, "ChaCha20");
    }
}
