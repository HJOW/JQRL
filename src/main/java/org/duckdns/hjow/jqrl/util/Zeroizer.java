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
package org.duckdns.hjow.jqrl.util;

import java.util.Arrays;

/**
 * 사용이 끝난 비밀 데이터(키, 공유 비밀, 중간 계산값)를 메모리에서 지우는 유틸리티이다.
 * <p>
 * 모든 메소드는 {@code null} 을 받으면 아무 일도 하지 않으므로, {@code finally} 블록에서 바로 호출할 수 있다.
 * </p>
 * <p>사용 예 :</p>
 * <pre>
 * byte[] secret = ...;
 * try {
 *     use(secret);
 * } finally {
 *     Zeroizer.wipe(secret);
 * }
 * </pre>
 * <p>
 * 한계 : 자바의 가비지 컬렉터가 객체를 옮기며 만든 복사본, {@code String} 과 같은 불변 객체,
 * 스왑 파일에 기록된 내용은 지울 수 없다. 비밀 값은 가능하면 {@code String} 으로 바꾸지 않고 배열로만 다룬다.
 * </p>
 */
public final class Zeroizer {

    /**
     * 인스턴스 생성을 막기 위한 생성자이다. 모든 기능은 정적 메소드로 사용한다.
     */
    private Zeroizer() {
    }

    /**
     * 바이트 배열 전체를 0 으로 채운다.
     *
     * @param data 지울 배열. {@code null} 이면 아무 일도 하지 않는다.
     */
    public static void wipe(byte[] data) {
        if (data != null) {
            Arrays.fill(data, (byte) 0);
        }
    }

    /**
     * int 배열 전체를 0 으로 채운다.
     *
     * @param data 지울 배열. {@code null} 이면 아무 일도 하지 않는다.
     */
    public static void wipe(int[] data) {
        if (data != null) {
            Arrays.fill(data, 0);
        }
    }

    /**
     * long 배열 전체를 0 으로 채운다.
     *
     * @param data 지울 배열. {@code null} 이면 아무 일도 하지 않는다.
     */
    public static void wipe(long[] data) {
        if (data != null) {
            Arrays.fill(data, 0L);
        }
    }

    /**
     * char 배열 전체를 0 으로 채운다. 패스워드를 {@code char[]} 로 받았을 때 사용한다.
     *
     * @param data 지울 배열. {@code null} 이면 아무 일도 하지 않는다.
     */
    public static void wipe(char[] data) {
        if (data != null) {
            Arrays.fill(data, '\0');
        }
    }

    /**
     * 바이트 배열의 배열을 안쪽 배열까지 모두 0 으로 채운다.
     *
     * @param data 지울 2차원 배열. {@code null} 이면 아무 일도 하지 않는다. 안쪽 요소가 {@code null} 이어도 된다.
     */
    public static void wipe(byte[][] data) {
        if (data == null) {
            return;
        }
        for (int i = 0; i < data.length; i++) {
            wipe(data[i]);
        }
    }
}
