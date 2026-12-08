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
 * 단방향 암호화(해시) 기능을 제공하는 패키지이다.
 * <ul>
 * <li>{@link org.duckdns.hjow.jqrl.digest.KeccakF1600} : Keccak-f[1600] 순열</li>
 * <li>{@link org.duckdns.hjow.jqrl.digest.KeccakSponge} : 스펀지 구조 (흡수와 짜내기)</li>
 * <li>{@link org.duckdns.hjow.jqrl.digest.KeccakDigest} : SHA3-224/256/384/512, SHAKE128/256 의 {@link java.security.MessageDigest} 구현</li>
 * <li>{@link org.duckdns.hjow.jqrl.digest.Shake} : 임의 길이 출력(XOF) API</li>
 * <li>{@link org.duckdns.hjow.jqrl.digest.Hmac} : HMAC (RFC 2104). SHA-3 와 SHA-2 계열을 지원한다.</li>
 * <li>{@link org.duckdns.hjow.jqrl.digest.Hkdf} : HKDF (RFC 5869)</li>
 * </ul>
 * <p>
 * 이 패키지의 해시 객체는 스레드에 안전하지 않다. 스레드마다 따로 만들어 쓴다.
 * </p>
 */
package org.duckdns.hjow.jqrl.digest;
