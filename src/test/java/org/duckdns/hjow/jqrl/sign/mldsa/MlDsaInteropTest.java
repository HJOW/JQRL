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
package org.duckdns.hjow.jqrl.sign.mldsa;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeNoException;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

import org.duckdns.hjow.jqrl.provider.JqrlProvider;
import org.junit.Test;

/**
 * JDK 24 이상에 내장된 ML-DSA 와 서로 키 인코딩, 서명, 검증이 호환되는지 확인하는 상호운용성 테스트이다.
 * 내장 ML-DSA 가 없는 JDK 에서는 건너뛴다.
 */
public class MlDsaInteropTest {

    /**
     * 비교할 파라미터 셋 이름이다.
     */
    private static final String[] NAMES = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};

    /**
     * 시험용 메시지이다.
     */
    private static final byte[] MESSAGE = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public MlDsaInteropTest() {
    }

    /**
     * JDK 에 내장된 ML-DSA 키 쌍을 만든다. 없으면 테스트를 건너뛴다.
     *
     * @param name 파라미터 셋 이름
     * @return JDK 의 키 쌍
     * @throws Exception 키 쌍을 만들지 못한 경우
     */
    private static KeyPair jdkPair(String name) throws Exception {
        try {
            return KeyPairGenerator.getInstance(name).generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            assumeNoException("이 JDK 에는 내장 ML-DSA 가 없다.", e);
            return null;
        }
    }

    /**
     * JDK 의 키와 JQRL 이 서로의 키 인코딩을 읽을 수 있고 바이트 단위로 같은지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void keyEncodingsAreCompatible() throws Exception {
        for (int i = 0; i < NAMES.length; i++) {
            KeyPair jdk = jdkPair(NAMES[i]);
            MlDsaPublicKey pub = MlDsaPublicKey.decode(jdk.getPublic().getEncoded());
            assertArrayEquals(NAMES[i] + " 공개키", jdk.getPublic().getEncoded(), pub.getEncoded());
            MlDsaPrivateKey priv = MlDsaPrivateKey.decode(jdk.getPrivate().getEncoded());
            assertArrayEquals(NAMES[i] + " 개인키", jdk.getPrivate().getEncoded(), priv.getEncoded());
            assertEquals(pub, priv.derivePublicKey());

            KeyPair mine = KeyPairGenerator.getInstance(NAMES[i], new JqrlProvider()).generateKeyPair();
            KeyFactory jdkFactory = KeyFactory.getInstance(NAMES[i]);
            PublicKey jdkPub = jdkFactory.generatePublic(new X509EncodedKeySpec(mine.getPublic().getEncoded()));
            assertArrayEquals(mine.getPublic().getEncoded(), jdkPub.getEncoded());
            PrivateKey jdkPriv = jdkFactory.generatePrivate(new PKCS8EncodedKeySpec(mine.getPrivate().getEncoded()));
            assertArrayEquals(mine.getPrivate().getEncoded(), jdkPriv.getEncoded());
        }
    }

    /**
     * JQRL 이 서명한 것을 JDK 가 검증하고, JDK 가 서명한 것을 JQRL 이 검증하는지 확인한다. (빈 컨텍스트, 순수 방식)
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void signaturesAreCompatible() throws Exception {
        for (int i = 0; i < NAMES.length; i++) {
            KeyPair jdk = jdkPair(NAMES[i]);

            // JDK 키를 JQRL 이 읽어서 서명 -> JDK 검증
            Signature mine = Signature.getInstance(NAMES[i], new JqrlProvider());
            mine.initSign(jdk.getPrivate());
            mine.update(MESSAGE);
            byte[] signature = mine.sign();
            Signature jdkVerifier = Signature.getInstance(NAMES[i]);
            jdkVerifier.initVerify(jdk.getPublic());
            jdkVerifier.update(MESSAGE);
            assertTrue(NAMES[i] + " JQRL -> JDK", jdkVerifier.verify(signature));
            jdkVerifier.initVerify(jdk.getPublic());
            jdkVerifier.update(new byte[] {9});
            assertFalse(jdkVerifier.verify(signature));

            // JDK 서명 -> JQRL 검증
            Signature jdkSigner = Signature.getInstance(NAMES[i]);
            jdkSigner.initSign(jdk.getPrivate());
            jdkSigner.update(MESSAGE);
            byte[] jdkSignature = jdkSigner.sign();
            Signature mineVerifier = Signature.getInstance(NAMES[i], new JqrlProvider());
            mineVerifier.initVerify(jdk.getPublic());
            mineVerifier.update(MESSAGE);
            assertTrue(NAMES[i] + " JDK -> JQRL", mineVerifier.verify(jdkSignature));
        }
    }
}
