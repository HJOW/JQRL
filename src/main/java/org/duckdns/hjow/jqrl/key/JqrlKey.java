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

import java.security.Key;

import org.duckdns.hjow.jqrl.util.ConstantTime;
import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * JQRL 키 객체의 공통 기반 클래스이다. {@link java.security.Key} 를 구현한다.
 * <p>
 * 키는 알고리즘 이름, 인코딩 형식 이름, 인코딩된 바이트로 이루어진다.
 * 인코딩 바이트는 만들 때 복사해서 보관하고, {@link #getEncoded()} 를 부를 때마다 새로 복사해서 돌려준다.
 * 따라서 호출한 쪽이 받은 배열을 바꾸어도 키 객체는 영향을 받지 않는다.
 * </p>
 * <p>
 * 이 클래스를 직접 쓰는 일은 거의 없다. 용도에 맞는 하위 클래스인
 * {@link JqrlPublicKey}, {@link JqrlPrivateKey}, {@link JqrlSecretKey} 를 쓴다.
 * </p>
 * <p>
 * 동작 규약
 * </p>
 * <ul>
 * <li>{@link #equals(Object)} 는 같은 클래스이고 알고리즘, 형식, 인코딩이 모두 같을 때 참이다. 인코딩 비교는 상수 시간이다.</li>
 * <li>{@link #toString()} 은 키 내용을 출력하지 않는다. 알고리즘, 형식, 길이만 보여 준다.</li>
 * <li>소거({@code destroy})를 지원하는 하위 클래스는 {@link #destroyKey()} 를 호출한다. 소거된 키에서
 *     {@link #getEncoded()} 를 부르면 {@link IllegalStateException} 이 발생한다.</li>
 * <li>직렬화할 수 있지만(자바 {@code Key} 의 규약), 개인키와 대칭키는 직렬화하면 키 내용이 스트림에 기록되므로 권장하지 않는다.</li>
 * </ul>
 */
public abstract class JqrlKey implements Key {

    /**
     * 직렬화 버전 번호이다.
     */
    private static final long serialVersionUID = 1L;

    /**
     * 알고리즘 이름이다. (예 : {@code "ML-KEM-768"})
     */
    private final String algorithm;

    /**
     * 인코딩 형식 이름이다. (예 : {@code "X.509"}, {@code "PKCS#8"}, {@code "RAW"})
     */
    private final String format;

    /**
     * 인코딩된 키 바이트이다. 소거되면 {@code null} 이 된다.
     */
    private byte[] encoded;

    /**
     * 소거되었는지 여부이다.
     */
    private boolean destroyed;

    /**
     * 키 객체를 만든다. 하위 클래스의 생성자에서 호출한다.
     *
     * @param algorithm 알고리즘 이름. 비어 있으면 안 된다.
     * @param format 인코딩 형식 이름. 비어 있으면 안 된다.
     * @param encoded 인코딩된 키 바이트. 복사해서 보관하므로, 호출한 쪽은 원본 배열을 지워도 된다.
     * @throws NullPointerException 인자가 {@code null} 인 경우
     * @throws IllegalArgumentException 알고리즘 이름이나 형식 이름이 비어 있는 경우
     */
    protected JqrlKey(String algorithm, String format, byte[] encoded) {
        if (algorithm == null) {
            throw new NullPointerException("algorithm");
        }
        if (format == null) {
            throw new NullPointerException("format");
        }
        if (encoded == null) {
            throw new NullPointerException("encoded");
        }
        if (algorithm.length() == 0 || format.length() == 0) {
            throw new IllegalArgumentException("알고리즘 이름과 형식 이름은 비어 있을 수 없다.");
        }
        this.algorithm = algorithm;
        this.format = format;
        this.encoded = encoded.clone();
    }

    /**
     * 알고리즘 이름을 반환한다.
     *
     * @return 알고리즘 이름 (예 : {@code "ML-KEM-768"})
     */
    public final String getAlgorithm() {
        return algorithm;
    }

    /**
     * 인코딩 형식 이름을 반환한다.
     *
     * @return 형식 이름 (예 : {@code "X.509"}, {@code "PKCS#8"}, {@code "RAW"})
     */
    public final String getFormat() {
        return format;
    }

    /**
     * 인코딩된 키 바이트의 복사본을 반환한다. 개인키와 대칭키의 경우 사용이 끝나면 호출한 쪽에서 지운다.
     *
     * @return 인코딩된 키 바이트의 새 복사본
     * @throws IllegalStateException 키가 이미 소거된 경우
     */
    public final synchronized byte[] getEncoded() {
        if (destroyed) {
            throw new IllegalStateException("이미 소거된 키이다.");
        }
        return encoded.clone();
    }

    /**
     * 키가 소거되었는지 확인한다. 하위 클래스가 {@code isDestroyed()} 를 구현할 때 쓴다.
     *
     * @return 소거되었으면 {@code true}
     */
    protected final synchronized boolean isKeyDestroyed() {
        return destroyed;
    }

    /**
     * 보관 중인 키 바이트를 0 으로 지우고 소거 상태로 바꾼다. 하위 클래스가 {@code destroy()} 를 구현할 때 쓴다.
     * 여러 번 불러도 안전하다.
     */
    protected final synchronized void destroyKey() {
        Zeroizer.wipe(encoded);
        encoded = null;
        destroyed = true;
    }

    /**
     * 키의 길이(인코딩된 바이트 수)를 반환한다. 소거된 키는 {@code -1} 을 반환한다.
     *
     * @return 인코딩된 바이트 수. 소거된 키는 {@code -1}
     */
    protected final synchronized int encodedLength() {
        return destroyed ? -1 : encoded.length;
    }

    /**
     * 다른 객체와 같은 키인지 비교한다.
     * <p>
     * 같은 클래스이고 알고리즘, 형식, 인코딩 바이트가 모두 같아야 한다. 인코딩 바이트는 상수 시간으로 비교한다.
     * 소거된 키는 어떤 키와도(자기 자신 제외) 같지 않다.
     * </p>
     *
     * @param o 비교할 객체
     * @return 같은 키이면 {@code true}
     */
    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (o == null || getClass() != o.getClass()) {
            return false;
        }
        JqrlKey other = (JqrlKey) o;
        if (!algorithm.equals(other.algorithm) || !format.equals(other.format)) {
            return false;
        }
        byte[] mine;
        byte[] theirs;
        synchronized (this) {
            mine = encoded == null ? null : encoded.clone();
        }
        synchronized (other) {
            theirs = other.encoded == null ? null : other.encoded.clone();
        }
        boolean same = mine != null && theirs != null && ConstantTime.equals(mine, theirs);
        Zeroizer.wipe(mine);
        Zeroizer.wipe(theirs);
        return same;
    }

    /**
     * {@link #equals(Object)} 와 일관된 해시 값을 반환한다.
     * <p>이 기본 구현은 알고리즘과 형식만 사용한다. 공개키는 인코딩까지 반영하도록 재정의한다. 개인키와 대칭키는 비밀 값이 해시에 반영되지 않도록 이 구현을 그대로 쓴다.</p>
     *
     * @return 해시 값
     */
    @Override
    public int hashCode() {
        return 31 * algorithm.hashCode() + format.hashCode();
    }

    /**
     * 키를 설명하는 문자열을 반환한다. 알고리즘, 형식, 길이만 담고 키 내용은 절대 담지 않는다.
     *
     * @return 설명 문자열 (예 : {@code "JqrlPublicKey[algorithm=ML-KEM-768, format=X.509, length=1206]"})
     */
    @Override
    public String toString() {
        int length = encodedLength();
        return getClass().getSimpleName() + "[algorithm=" + algorithm + ", format=" + format
                + (length < 0 ? ", destroyed" : ", length=" + length) + "]";
    }
}
