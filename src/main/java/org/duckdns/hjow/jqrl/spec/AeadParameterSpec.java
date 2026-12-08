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
package org.duckdns.hjow.jqrl.spec;

import java.security.spec.AlgorithmParameterSpec;

/**
 * AEAD 암호(AES-GCM, ChaCha20-Poly1305 등)의 nonce 와 태그 길이를 지정하는 파라미터 명세이다.
 * <p>
 * 자바 7 이상의 {@code GCMParameterSpec} 과 같은 용도이며, 자바 6 에서도 쓸 수 있다.
 * JQRL 의 암호기는 {@code GCMParameterSpec} 과 {@code IvParameterSpec}(태그 16바이트) 도 받는다.
 * </p>
 * <pre>
 * AeadParameterSpec spec = new AeadParameterSpec(nonce, 128);   // 태그 128비트
 * cipher.init(JqrlCipher.ENCRYPT_MODE, key, spec);
 * </pre>
 */
public final class AeadParameterSpec implements AlgorithmParameterSpec {

    /**
     * nonce 이다.
     */
    private final byte[] nonce;

    /**
     * 태그 길이(비트)이다.
     */
    private final int tagLengthBits;

    /**
     * 명세를 만든다.
     *
     * @param nonce nonce. 복사해서 보관한다.
     * @param tagLengthBits 태그 길이(비트). 8의 배수여야 한다. (예 : 128)
     * @throws IllegalArgumentException nonce 가 {@code null} 이거나 태그 길이가 8의 배수가 아니거나 0 이하인 경우
     */
    public AeadParameterSpec(byte[] nonce, int tagLengthBits) {
        if (nonce == null) {
            throw new IllegalArgumentException("nonce 가 null 이다.");
        }
        if (tagLengthBits <= 0 || tagLengthBits % 8 != 0) {
            throw new IllegalArgumentException("태그 길이(비트)는 8의 배수인 양수여야 한다 : " + tagLengthBits);
        }
        this.nonce = nonce.clone();
        this.tagLengthBits = tagLengthBits;
    }

    /**
     * nonce 를 알려 준다.
     *
     * @return nonce 의 복사본
     */
    public byte[] getNonce() {
        return nonce.clone();
    }

    /**
     * 태그 길이를 알려 준다.
     *
     * @return 태그 길이(비트)
     */
    public int getTagLengthBits() {
        return tagLengthBits;
    }
}
