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
package org.duckdns.hjow.jqrl.key;

import javax.crypto.SecretKey;
import javax.security.auth.Destroyable;

/**
 * JQRL 의 대칭키(비밀키)이다. {@link javax.crypto.SecretKey} 와 {@link javax.security.auth.Destroyable} 을 구현한다.
 * <p>
 * 인코딩 형식은 {@code "RAW"} (키 바이트 그대로) 이다. AES-256-GCM, ChaCha20-Poly1305 의 키와 KEM 이 만든 공유 비밀에 쓴다.
 * 사용이 끝나면 {@link #destroy()} 로 메모리의 키 내용을 지운다. 소거된 뒤에는 {@link #getEncoded()} 를 쓸 수 없다.
 * </p>
 * <p>사용 예 :</p>
 * <pre>
 * JqrlSecretKey key = new JqrlSecretKey("AES-256-GCM", keyBytes);
 * Zeroizer.wipe(keyBytes);           // 이 객체가 복사본을 가지고 있다
 * try {
 *     encrypt(key, plaintext);
 * } finally {
 *     key.destroy();
 * }
 * </pre>
 * <p>
 * {@code hashCode()} 는 비밀 값이 반영되지 않는 기반 클래스의 구현을 그대로 쓴다.
 * {@code toString()} 은 키 내용을 출력하지 않는다.
 * </p>
 */
public class JqrlSecretKey extends JqrlKey implements SecretKey, Destroyable {

    /**
     * 직렬화 버전 번호이다.
     */
    private static final long serialVersionUID = 1L;

    /**
     * 인코딩 형식 이름이다. 값은 항상 {@code "RAW"} 이다.
     */
    public static final String FORMAT_RAW = "RAW";

    /**
     * 대칭키 객체를 만든다. 인코딩 형식은 {@link #FORMAT_RAW} 로 고정된다.
     *
     * @param algorithm 알고리즘 이름 (예 : {@code "AES-256-GCM"}). 비어 있으면 안 된다.
     * @param key 키 바이트. 복사해서 보관하므로, 호출한 쪽은 원본 배열을 지워야 한다.
     * @throws NullPointerException 인자가 {@code null} 인 경우
     * @throws IllegalArgumentException 알고리즘 이름이 비어 있거나 키 길이가 0 인 경우
     */
    public JqrlSecretKey(String algorithm, byte[] key) {
        super(algorithm, FORMAT_RAW, key);
        if (key.length == 0) {
            throw new IllegalArgumentException("대칭키의 길이는 0 일 수 없다.");
        }
    }

    /**
     * 키 내용을 0 으로 덮어쓰고 소거 상태로 바꾼다. 여러 번 불러도 안전하다.
     * <p>이 메소드로 지워지는 것은 이 객체가 보관한 복사본뿐이다. {@link #getEncoded()} 로 받은 배열은 호출한 쪽에서 지워야 한다.</p>
     */
    public void destroy() {
        destroyKey();
    }

    /**
     * 키가 소거되었는지 확인한다.
     *
     * @return {@link #destroy()} 로 소거되었으면 {@code true}
     */
    public boolean isDestroyed() {
        return isKeyDestroyed();
    }
}
