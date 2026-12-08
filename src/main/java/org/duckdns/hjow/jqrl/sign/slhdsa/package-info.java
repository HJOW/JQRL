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
 * SLH-DSA(NIST FIPS 205, 상태 없는 해시 기반 전자서명)를 제공하는 패키지이다.
 * SHA2 계열과 SHAKE 계열 각각 128/192/256 비트 보안 강도의 작은 서명(s)과 빠른 서명(f), 모두 12종을 지원한다.
 * <ul>
 * <li>{@link org.duckdns.hjow.jqrl.sign.slhdsa.SlhDsa} : 바이트 배열 수준의 연산 (키 생성, 서명, 검증)</li>
 * <li>{@link org.duckdns.hjow.jqrl.sign.slhdsa.SlhDsaParameterSet} : 파라미터 셋 12종</li>
 * <li>{@link org.duckdns.hjow.jqrl.sign.slhdsa.SlhDsaPublicKey}, {@link org.duckdns.hjow.jqrl.sign.slhdsa.SlhDsaPrivateKey} : 키 객체</li>
 * <li>{@code SlhDsaSignature}, {@code SlhDsaKeyPairGenerator}, {@code SlhDsaKeyFactory} : JCA SPI. Provider 에 등록되어 있다.</li>
 * </ul>
 * <p>
 * 서명은 기본적으로 무작위 값을 섞는 hedged 방식이다. 컨텍스트, 결정적 서명, 사전 해시는
 * {@link org.duckdns.hjow.jqrl.spec.SignatureParameterSpec} 으로 고른다.
 * 서명 속도는 파라미터 셋에 따라 크게 다르다. 작은 서명(s)은 서명 생성이 느리고(순수 자바로 수 초), 빠른 서명(f)은 서명이 크다.
 * </p>
 */
package org.duckdns.hjow.jqrl.sign.slhdsa;
