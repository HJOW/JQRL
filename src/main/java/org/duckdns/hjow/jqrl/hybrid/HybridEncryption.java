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
package org.duckdns.hjow.jqrl.hybrid;

import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;

import javax.crypto.BadPaddingException;

import org.duckdns.hjow.jqrl.digest.Hkdf;
import org.duckdns.hjow.jqrl.digest.KeccakDigest;
import org.duckdns.hjow.jqrl.kem.MlKem;
import org.duckdns.hjow.jqrl.kem.MlKemParameterSet;
import org.duckdns.hjow.jqrl.kem.MlKemPrivateKey;
import org.duckdns.hjow.jqrl.kem.MlKemPublicKey;
import org.duckdns.hjow.jqrl.symmetric.Aead;
import org.duckdns.hjow.jqrl.symmetric.AesGcm;
import org.duckdns.hjow.jqrl.symmetric.ChaCha20Poly1305;
import org.duckdns.hjow.jqrl.symmetric.TagMismatchException;
import org.duckdns.hjow.jqrl.util.Bytes;
import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * 하이브리드 비대칭 암호화이다. 받는 사람의 ML-KEM 공개키로 공유 비밀을 캡슐화하고, HKDF 로 키를 유도해,
 * AES-256-GCM 또는 ChaCha20-Poly1305 로 데이터를 암호화한다. 표준 구성요소(KEM, KDF, AEAD)만 조합한 것이다.
 * <p>
 * 암호문(메시지) 형식은 다음과 같다. 자세한 내용과 유도 과정은 {@code docs/HYBRID_FORMAT.md} 에 있다.
 * </p>
 * <pre>
 * 헤더 4바이트 : 버전(1), ML-KEM 번호(1=512, 2=768, 3=1024), AEAD 번호(1=AES-256-GCM, 2=ChaCha20-Poly1305), 예약(0)
 * KEM 암호문   : ML-KEM 암호문 (768 / 1088 / 1568 바이트)
 * AEAD 암호문  : 암호문 || 인증 태그(16바이트)
 * </pre>
 * <p>
 * 키와 nonce 는 KEM 이 매번 새로 만드는 공유 비밀에서 유도하므로 메시지에 nonce 를 싣지 않으며, nonce 를 재사용할 위험이 없다.
 * 헤더와 호출자가 준 추가 인증 데이터는 AEAD 의 인증 대상이다.
 * </p>
 * <pre>
 * byte[] message = HybridEncryption.encrypt(publicKey, HybridEncryption.AEAD_AES_256_GCM, header, plaintext, null);
 * byte[] plain   = HybridEncryption.decrypt(privateKey, header, message);   // 변조되었으면 BadPaddingException
 * </pre>
 */
public final class HybridEncryption {

    /**
     * 형식 버전이다.
     */
    public static final int VERSION = 1;

    /**
     * AEAD 번호 : AES-256-GCM 이다.
     */
    public static final int AEAD_AES_256_GCM = 1;

    /**
     * AEAD 번호 : ChaCha20-Poly1305 이다.
     */
    public static final int AEAD_CHACHA20_POLY1305 = 2;

    /**
     * 헤더의 길이(바이트)이다.
     */
    public static final int HEADER_LENGTH = 4;

    /**
     * AEAD 태그의 길이(바이트)이다.
     */
    public static final int TAG_LENGTH = 16;

    /**
     * 키 유도에 쓰는 HMAC 알고리즘이다.
     */
    private static final String KDF = "HmacSHA3-256";

    /**
     * 키 유도의 {@code info} 앞에 붙는 고정 문자열이다. (ASCII)
     */
    private static final byte[] LABEL = {'J', 'Q', 'R', 'L', '-', 'H', 'Y', 'B', 'R', 'I', 'D', '-', 'v', '1'};

    /**
     * 인스턴스를 만들 수 없다. 정적 메소드만 쓴다.
     */
    private HybridEncryption() {
    }

    /**
     * 공개키로 암호화한다.
     *
     * @param publicKey 받는 사람의 ML-KEM 공개키
     * @param aeadId AEAD 번호 ({@link #AEAD_AES_256_GCM} 또는 {@link #AEAD_CHACHA20_POLY1305})
     * @param aad 추가 인증 데이터(암호화하지 않고 인증만 한다). {@code null} 이면 빈 값이다. 복호화할 때 같은 값을 줘야 한다.
     * @param plaintext 평문
     * @param random 난수 발생기. {@code null} 이면 새 {@link SecureRandom} 을 쓴다.
     * @return 암호문 메시지
     * @throws IllegalArgumentException AEAD 번호가 올바르지 않은 경우
     */
    public static byte[] encrypt(MlKemPublicKey publicKey, int aeadId, byte[] aad, byte[] plaintext, SecureRandom random) {
        Aead aead = aeadOf(aeadId);
        MlKemParameterSet set = publicKey.getParameterSet();
        byte[] ek = publicKey.getRawKey();
        byte[][] encapsulated = MlKem.encapsulate(set, ek, random);
        try {
            return seal(set, aeadId, aead, ek, encapsulated[0], encapsulated[1], aad, plaintext);
        } finally {
            Zeroizer.wipe(encapsulated[0]);
        }
    }

    /**
     * 개인키로 복호화한다. 변조, 잘못된 키, 잘못된 추가 인증 데이터는 모두 같은 예외로 알린다.
     *
     * @param privateKey 받는 사람의 ML-KEM 개인키
     * @param aad 암호화할 때 쓴 추가 인증 데이터 ({@code null} 이면 빈 값)
     * @param message 암호문 메시지
     * @return 평문
     * @throws BadPaddingException 형식이 맞지 않거나(버전, 번호, 길이), 이 개인키와 맞지 않거나, 인증에 실패한 경우
     */
    public static byte[] decrypt(MlKemPrivateKey privateKey, byte[] aad, byte[] message) throws BadPaddingException {
        MlKemParameterSet set = privateKey.getParameterSet();
        int ctLength = set.getCiphertextLength();
        if (message == null || message.length < HEADER_LENGTH + ctLength + TAG_LENGTH) {
            throw new TagMismatchException();
        }
        if ((message[0] & 0xff) != VERSION || (message[1] & 0xff) != set.getId() || message[3] != 0) {
            throw new TagMismatchException();
        }
        int aeadId = message[2] & 0xff;
        Aead aead;
        try {
            aead = aeadOf(aeadId);
        } catch (IllegalArgumentException e) {
            throw new TagMismatchException();
        }
        byte[] ct = Bytes.slice(message, HEADER_LENGTH, ctLength);
        byte[] sealed = Bytes.slice(message, HEADER_LENGTH + ctLength, message.length - HEADER_LENGTH - ctLength);
        byte[] dk = privateKey.getDecapsulationKey();
        byte[] secret = null;
        byte[] okm = null;
        byte[] aeadKey = null;
        try {
            secret = MlKem.decapsulate(set, dk, ct);
            byte[] header = Bytes.slice(message, 0, HEADER_LENGTH);
            okm = deriveKeyAndNonce(header, MlKem.encapsulationKeyOf(set, dk), secret);
            aeadKey = Bytes.slice(okm, 0, 32);
            return aead.decrypt(aeadKey, Bytes.slice(okm, 32, 12), concatAad(header, aad), sealed, TAG_LENGTH);
        } finally {
            Zeroizer.wipe(aeadKey);
            Zeroizer.wipe(dk);
            Zeroizer.wipe(secret);
            Zeroizer.wipe(okm);
        }
    }

    /**
     * 주어진 암호문 메시지의 길이가 평문 길이에서 얼마나 늘어나는지 알려 준다.
     *
     * @param set 파라미터 셋
     * @return 늘어나는 바이트 수 (헤더 + KEM 암호문 + 태그)
     */
    public static int overhead(MlKemParameterSet set) {
        return HEADER_LENGTH + set.getCiphertextLength() + TAG_LENGTH;
    }

    /**
     * 이름으로 AEAD 번호를 찾는다.
     *
     * @param name {@code "AES-256-GCM"} 또는 {@code "ChaCha20-Poly1305"} (대소문자와 {@code -}, {@code _} 무시)
     * @return AEAD 번호. 모르는 이름이면 0
     */
    public static int aeadIdOf(String name) {
        if (name == null) {
            return 0;
        }
        String key = name.toUpperCase(java.util.Locale.ENGLISH).replace("-", "").replace("_", "");
        if ("AES256GCM".equals(key)) {
            return AEAD_AES_256_GCM;
        }
        if ("CHACHA20POLY1305".equals(key)) {
            return AEAD_CHACHA20_POLY1305;
        }
        return 0;
    }

    /**
     * 캡슐화 결과로 메시지를 봉인한다. 시험 벡터 확인을 위해 패키지 안에서 쓸 수 있게 분리하였다.
     *
     * @param set 파라미터 셋
     * @param aeadId AEAD 번호
     * @param aead AEAD 알고리즘
     * @param ek 받는 사람의 캡슐화 키
     * @param secret 공유 비밀
     * @param kemCiphertext KEM 암호문
     * @param aad 추가 인증 데이터
     * @param plaintext 평문
     * @return 암호문 메시지
     */
    static byte[] seal(MlKemParameterSet set, int aeadId, Aead aead, byte[] ek, byte[] secret, byte[] kemCiphertext,
            byte[] aad, byte[] plaintext) {
        byte[] header = {(byte) VERSION, (byte) set.getId(), (byte) aeadId, 0};
        byte[] okm = deriveKeyAndNonce(header, ek, secret);
        byte[] aeadKey = Bytes.slice(okm, 0, 32);
        try {
            byte[] sealed = aead.encrypt(aeadKey, Bytes.slice(okm, 32, 12), concatAad(header, aad), plaintext, TAG_LENGTH);
            return Bytes.concat(header, kemCiphertext, sealed);
        } finally {
            Zeroizer.wipe(aeadKey);
            Zeroizer.wipe(okm);
        }
    }

    /**
     * AEAD 번호로 알고리즘 객체를 얻는다.
     *
     * @param aeadId AEAD 번호
     * @return AEAD 알고리즘
     * @throws IllegalArgumentException 알 수 없는 번호인 경우
     */
    static Aead aeadOf(int aeadId) {
        if (aeadId == AEAD_AES_256_GCM) {
            return new AesGcm();
        }
        if (aeadId == AEAD_CHACHA20_POLY1305) {
            return new ChaCha20Poly1305();
        }
        throw new IllegalArgumentException("알 수 없는 AEAD 번호이다 : " + aeadId);
    }

    /**
     * 공유 비밀에서 AEAD 키(32바이트)와 nonce(12바이트)를 유도한다.
     * {@code HKDF-SHA3-256(salt 없음, ikm = 공유 비밀, info = 라벨 || 헤더 || SHA3-256(캡슐화 키), 길이 44)} 이다.
     *
     * @param header 헤더 4바이트
     * @param ek 받는 사람의 캡슐화 키
     * @param secret 공유 비밀
     * @return 키 32바이트 다음에 nonce 12바이트
     */
    private static byte[] deriveKeyAndNonce(byte[] header, byte[] ek, byte[] secret) {
        byte[] info = Bytes.concat(LABEL, header, new KeccakDigest.Sha3_256().digest(ek));
        try {
            return Hkdf.derive(KDF, null, secret, info, 44);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("내부 오류 : " + KDF);
        }
    }

    /**
     * AEAD 의 추가 인증 데이터를 만든다. 헤더 뒤에 호출자의 데이터를 붙인다.
     *
     * @param header 헤더 4바이트
     * @param aad 호출자의 추가 인증 데이터 ({@code null} 가능)
     * @return {@code 헤더 || aad}
     */
    private static byte[] concatAad(byte[] header, byte[] aad) {
        return aad == null ? header : Bytes.concat(header, aad);
    }
}
