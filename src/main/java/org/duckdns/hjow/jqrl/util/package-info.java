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

/**
 * 모든 암호 구현이 공통으로 쓰는 바이트 처리 유틸리티 패키지이다.
 * <ul>
 * <li>{@link org.duckdns.hjow.jqrl.util.Bytes} : 배열 결합, 자르기, XOR, 엔디언 변환</li>
 * <li>{@link org.duckdns.hjow.jqrl.util.Hex}, {@link org.duckdns.hjow.jqrl.util.Base64Codec} : 문자열 인코딩과 디코딩</li>
 * <li>{@link org.duckdns.hjow.jqrl.util.ConstantTime} : 비밀 데이터를 다룰 때 쓰는 상수 시간 비교와 선택</li>
 * <li>{@link org.duckdns.hjow.jqrl.util.Zeroizer} : 사용이 끝난 비밀 버퍼 소거</li>
 * </ul>
 * <p>자바 6 에는 {@code java.util.Base64} 와 {@code java.util.Objects} 가 없어서 이 패키지에서 직접 제공한다.</p>
 */
package org.duckdns.hjow.jqrl.util;
