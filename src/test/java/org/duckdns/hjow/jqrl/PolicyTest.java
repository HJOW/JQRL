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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;

import org.junit.Test;

/**
 * 프로젝트 금지 사항을 컴파일된 클래스 파일에서 확인하는 시험이다. (PLAN.md 의 7단계 "금지 사항 점검")
 * <ul>
 * <li>모든 클래스 파일이 자바 6(버전 50)용이다.</li>
 * <li>{@code com.sun}, {@code sun.misc}, 스프링, 자바 7 이상에만 있는 API({@code java.util.Objects}, {@code java.util.Base64},
 *     {@code java.nio.charset.StandardCharsets}, {@code java.nio.file}, {@code java.util.function}, {@code java.util.stream})를 참조하지 않는다.</li>
 * </ul>
 * 클래스 파일이 디렉터리에 있을 때(Maven 의 {@code target/classes})만 실행한다.
 */
public class PolicyTest {

    /**
     * 클래스 파일에 나오면 안 되는 문자열(내부 이름 형식)이다.
     */
    private static final String[] FORBIDDEN = {"com/sun/", "sun/misc/", "org/springframework/", "java/util/Objects",
        "java/util/Base64", "java/nio/charset/StandardCharsets", "java/nio/file/", "java/util/function/",
        "java/util/stream/", "java/lang/invoke/", "java/util/concurrent/ThreadLocalRandom"};

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public PolicyTest() {
    }

    /**
     * 라이브러리 클래스 파일이 있는 디렉터리를 찾는다.
     *
     * @return 디렉터리. 디렉터리가 아니면(JAR 등) {@code null}
     * @throws Exception 위치를 알 수 없는 경우
     */
    private static File classesDirectory() throws Exception {
        File location = new File(Jqrl.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        return location.isDirectory() ? location : null;
    }

    /**
     * 디렉터리 아래의 모든 {@code .class} 파일을 모은다.
     *
     * @param dir 디렉터리
     * @param out 결과를 담을 목록
     */
    private static void collect(File dir, List<File> out) {
        File[] children = dir.listFiles();
        if (children == null) {
            return;
        }
        for (int i = 0; i < children.length; i++) {
            if (children[i].isDirectory()) {
                collect(children[i], out);
            } else if (children[i].getName().endsWith(".class")) {
                out.add(children[i]);
            }
        }
    }

    /**
     * 파일 전체를 읽는다.
     *
     * @param file 파일
     * @return 내용
     * @throws Exception 읽지 못한 경우
     */
    private static byte[] read(File file) throws Exception {
        InputStream in = new FileInputStream(file);
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) >= 0) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

    /**
     * 모든 클래스 파일이 자바 6 용이고 금지된 API 를 참조하지 않는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void classFilesFollowTheRules() throws Exception {
        File dir = classesDirectory();
        assumeTrue("클래스 파일이 디렉터리에 있을 때만 확인한다.", dir != null);
        List<File> files = new ArrayList<File>();
        collect(dir, files);
        assertTrue("클래스 파일이 너무 적다 : " + files.size(), files.size() > 100);
        for (int i = 0; i < files.size(); i++) {
            byte[] bytes = read(files.get(i));
            assertEquals(files.get(i).getName() + " 매직 번호", 0xCAFEBABE, ((bytes[0] & 0xff) << 24) | ((bytes[1] & 0xff) << 16)
                    | ((bytes[2] & 0xff) << 8) | (bytes[3] & 0xff));
            int major = ((bytes[6] & 0xff) << 8) | (bytes[7] & 0xff);
            assertEquals(files.get(i).getName() + " 클래스 파일 버전(자바 6 은 50)", 50, major);
            String text = new String(bytes, "ISO-8859-1");
            for (int f = 0; f < FORBIDDEN.length; f++) {
                assertTrue(files.get(i).getName() + " 가 금지된 " + FORBIDDEN[f] + " 를 참조한다.", text.indexOf(FORBIDDEN[f]) < 0);
            }
        }
    }
}
