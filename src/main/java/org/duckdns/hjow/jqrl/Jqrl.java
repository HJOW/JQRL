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
package org.duckdns.hjow.jqrl;

import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

/**
 * JQRL(Java - Quantum Resistance Library) 의 진입점 클래스이다.
 * <p>
 * 현재는 라이브러리 이름과 버전 정보를 제공한다.
 * 이후 단계에서 해시, 대칭 암호화, 키 캡슐화, 전자서명을 간단히 호출하는 정적 메소드가 추가된다.
 * </p>
 * <p>사용 예 :</p>
 * <pre>
 * String name    = Jqrl.NAME;          // "JQRL"
 * String version = Jqrl.getVersion();  // 예 : "0.0.1"
 * </pre>
 * <p>
 * 이 클래스는 인스턴스를 만들 수 없다. 모든 멤버는 정적이며 여러 스레드에서 동시에 사용해도 안전하다.
 * </p>
 */
public final class Jqrl {

    /**
     * 라이브러리 이름이다.
     * <p>로그나 화면에 라이브러리를 표시할 때 사용한다. 값은 항상 {@code "JQRL"} 이다.</p>
     */
    public static final String NAME = "JQRL";

    /**
     * 버전 정보를 읽지 못했을 때 {@link #getVersion()} 이 반환하는 값이다.
     * <p>
     * 빌드하지 않은 소스를 IDE 에서 바로 실행하는 등 버전 리소스가 없는 경우에 반환된다.
     * {@code Jqrl.UNKNOWN_VERSION.equals(Jqrl.getVersion())} 로 버전 정보 유무를 확인할 수 있다.
     * </p>
     */
    public static final String UNKNOWN_VERSION = "unknown";

    /**
     * 버전 정보가 담긴 리소스 파일의 이름이다.
     * <p>
     * 이 클래스와 같은 패키지 경로에 있다. 빌드할 때 Maven 리소스 필터링으로 프로젝트 버전이 채워진다.
     * </p>
     */
    private static final String VERSION_RESOURCE = "jqrl.properties";

    /**
     * 버전 리소스 파일에서 버전 값을 담고 있는 키 이름이다.
     */
    private static final String VERSION_KEY = "version";

    /**
     * 클래스가 로딩될 때 한 번 읽어 둔 버전 문자열이다. {@link #getVersion()} 으로 조회한다.
     */
    private static final String VERSION = loadVersion();

    /**
     * 인스턴스 생성을 막기 위한 생성자이다. 이 클래스의 기능은 모두 정적 멤버로 사용한다.
     */
    private Jqrl() {
    }

    /**
     * 라이브러리 버전을 반환한다.
     * <p>
     * 값은 빌드에 사용한 Maven 프로젝트 버전(예 : {@code "0.0.1"})과 같다.
     * 버전 정보를 읽지 못하면 {@link #UNKNOWN_VERSION} 을 반환하며, {@code null} 은 반환하지 않는다.
     * </p>
     *
     * @return 라이브러리 버전 문자열
     */
    public static String getVersion() {
        return VERSION;
    }

    /**
     * 클래스패스에 있는 버전 리소스 파일에서 버전 문자열을 읽는다.
     * <p>클래스 초기화 때 한 번만 호출된다. 읽기에 실패해도 예외를 던지지 않는다.</p>
     *
     * @return 읽은 버전 문자열. 리소스가 없거나 값이 비어 있거나 읽기에 실패하면 {@link #UNKNOWN_VERSION}
     */
    private static String loadVersion() {
        InputStream in = Jqrl.class.getResourceAsStream(VERSION_RESOURCE);
        if (in == null) {
            return UNKNOWN_VERSION;
        }
        try {
            Properties props = new Properties();
            props.load(in);
            String value = props.getProperty(VERSION_KEY);
            if (value == null) {
                return UNKNOWN_VERSION;
            }
            value = value.trim();
            return value.length() == 0 ? UNKNOWN_VERSION : value;
        } catch (IOException e) {
            return UNKNOWN_VERSION;
        } finally {
            try {
                in.close();
            } catch (IOException ignored) {
                // 읽기용 스트림이므로 닫기 실패는 결과에 영향이 없어 무시한다.
            }
        }
    }
}
