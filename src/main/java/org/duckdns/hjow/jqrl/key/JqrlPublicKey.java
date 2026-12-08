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

import java.security.PublicKey;
import java.util.Arrays;

/**
 * JQRL 의 공개키이다. {@link java.security.PublicKey} 를 구현한다.
 * <p>
 * 공개키는 비밀이 아니므로 소거 기능이 없다. 인코딩 형식은 보통 {@code "X.509"} (SubjectPublicKeyInfo) 이다.
 * 알고리즘별 공개키 클래스(예 : ML-KEM 공개키)가 이 클래스를 상속한다.
 * </p>
 * <p>사용 예 :</p>
 * <pre>
 * PublicKey pub = new JqrlPublicKey("ML-KEM-768", "X.509", x509Der);
 * byte[] der = pub.getEncoded();
 * </pre>
 */
public class JqrlPublicKey extends JqrlKey implements PublicKey {

    /**
     * 직렬화 버전 번호이다.
     */
    private static final long serialVersionUID = 1L;

    /**
     * 공개키 객체를 만든다.
     *
     * @param algorithm 알고리즘 이름. 비어 있으면 안 된다.
     * @param format 인코딩 형식 이름 (보통 {@code "X.509"}). 비어 있으면 안 된다.
     * @param encoded 인코딩된 공개키 바이트. 복사해서 보관한다.
     * @throws NullPointerException 인자가 {@code null} 인 경우
     * @throws IllegalArgumentException 알고리즘 이름이나 형식 이름이 비어 있는 경우
     */
    public JqrlPublicKey(String algorithm, String format, byte[] encoded) {
        super(algorithm, format, encoded);
    }

    /**
     * 알고리즘, 형식, 인코딩 바이트를 모두 반영한 해시 값을 반환한다. 공개 정보이므로 반영해도 안전하다.
     *
     * @return 해시 값
     */
    @Override
    public int hashCode() {
        return 31 * super.hashCode() + Arrays.hashCode(getEncoded());
    }
}
