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
 * 대칭 암호(양방향 암호화)를 제공하는 패키지이다.
 * <ul>
 * <li>{@link org.duckdns.hjow.jqrl.symmetric.AesEngine} : AES 블록 암호 (암호화 방향만, 상수 시간)</li>
 * <li>{@link org.duckdns.hjow.jqrl.symmetric.AesGcm} : AES-256-GCM (NIST SP 800-38D)</li>
 * <li>{@link org.duckdns.hjow.jqrl.symmetric.ChaCha20Poly1305} : ChaCha20-Poly1305 (RFC 8439)</li>
 * <li>{@link org.duckdns.hjow.jqrl.symmetric.SymmetricKeys} : 키와 nonce 생성 유틸</li>
 * </ul>
 * <p>
 * 두 AEAD 알고리즘은 {@link org.duckdns.hjow.jqrl.symmetric.Aead} 인터페이스로 같은 방식으로 쓴다.
 * {@code Cipher} 와 같은 사용법이 필요하면 {@code org.duckdns.hjow.jqrl.cipher} 패키지의 {@code JqrlCipher} 를 쓴다.
 * 이 패키지의 객체는 스레드에 안전하지 않다. (정적 메소드는 안전하다.)
 * </p>
 */
package org.duckdns.hjow.jqrl.symmetric;
