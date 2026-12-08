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
 * 키 인코딩에 필요한 최소한의 ASN.1 DER 처리 패키지이다.
 * <ul>
 * <li>{@link org.duckdns.hjow.jqrl.asn1.Der} : DER 요소 생성</li>
 * <li>{@link org.duckdns.hjow.jqrl.asn1.DerReader}, {@link org.duckdns.hjow.jqrl.asn1.DerValue} : 엄격한 DER 해석</li>
 * <li>{@link org.duckdns.hjow.jqrl.asn1.Oid} : 객체 식별자(OID) 변환</li>
 * <li>{@link org.duckdns.hjow.jqrl.asn1.AlgorithmIdentifier}, {@link org.duckdns.hjow.jqrl.asn1.SubjectPublicKeyInfo},
 *     {@link org.duckdns.hjow.jqrl.asn1.PrivateKeyInfo} : X.509 공개키와 PKCS#8 개인키 구조</li>
 * <li>{@link org.duckdns.hjow.jqrl.asn1.Pem} : PEM 텍스트 입출력</li>
 * </ul>
 * <p>
 * 범용 ASN.1 라이브러리가 아니다. 키 구조에 필요한 타입(SEQUENCE, INTEGER, OCTET STRING, BIT STRING, OBJECT IDENTIFIER, NULL, 문맥 태그)만
 * 다루며, 해석은 BER 의 느슨한 형식을 받지 않고 DER 규칙(최소 길이 표기, 정해진 길이)을 엄격하게 따른다.
 * </p>
 */
package org.duckdns.hjow.jqrl.asn1;
