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
 * {@code javax.crypto.Cipher} 와 같은 사용법을 제공하는 패키지이다.
 * <ul>
 * <li>{@link org.duckdns.hjow.jqrl.cipher.JqrlCipher} : {@code Cipher} 와 같은 메소드 구성의 자체 파사드.
 *     Oracle JDK 의 JCE 코드서명 검사에 걸리지 않으므로 어느 JVM 에서든 쓸 수 있다.</li>
 * <li>{@link org.duckdns.hjow.jqrl.cipher.CoreCipherSpi} : 같은 엔진을 {@code Cipher} 의 SPI 로 연결하는 어댑터.
 *     JQRL Provider 에 등록되어 있다. (서명 검사를 하지 않는 JVM 에서 {@code Cipher.getInstance("...", "JQRL")} 로 쓴다.)</li>
 * <li>{@link org.duckdns.hjow.jqrl.cipher.CipherCore} : 두 경로가 공유하는 내부 엔진 인터페이스</li>
 * </ul>
 */
package org.duckdns.hjow.jqrl.cipher;
