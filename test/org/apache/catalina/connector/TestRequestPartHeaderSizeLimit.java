/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.catalina.connector;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import jakarta.servlet.MultipartConfigElement;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/**
 * Tests the enforcement of {@link Connector#getMaxPartHeaderSize()} for
 * multipart/form-data requests (CVE-2025-48976).
 */
public class TestRequestPartHeaderSizeLimit extends TomcatBaseTest {

    private static final String CRLF = "\r\n";

    private static final String BOUNDARY = "partHeaderSizeLimitBoundary";


    /*
     * A part whose headers exceed maxPartHeaderSize must be rejected. The
     * FileUpload layer raises a SizeLimitExceededException which the container
     * reports from getParts() as an IllegalStateException.
     */
    @Test
    public void testPartHeaderExceedsMaxPartHeaderSize() throws Exception {
        String response = doTestUpload(256, 300);
        Assert.assertEquals("RESULT:IllegalStateException:SizeLimitExceededException:published=0", response);
    }


    /*
     * Part headers within maxPartHeaderSize must still be accepted.
     */
    @Test
    public void testPartHeaderWithinMaxPartHeaderSize() throws Exception {
        String response = doTestUpload(256, 10);
        Assert.assertEquals("RESULT:parts=1:published=1", response);
    }


    /*
     * The default maxPartHeaderSize is 512 bytes (CVE-2025-48976): part headers
     * below it are accepted and part headers above it are rejected.
     */
    @Test
    public void testDefaultMaxPartHeaderSize() throws Exception {
        Assert.assertEquals(512, new Connector().getMaxPartHeaderSize());
        String response = doTestUpload(null, 100);
        Assert.assertEquals("RESULT:parts=1:published=1", response);
    }


    @Test
    public void testDefaultMaxPartHeaderSizeExceeded() throws Exception {
        String response = doTestUpload(null, 1000);
        Assert.assertEquals("RESULT:IllegalStateException:SizeLimitExceededException:published=0", response);
    }


    private String doTestUpload(Integer maxPartHeaderSize, int headerPadding) throws Exception {

        Tomcat tomcat = getTomcatInstance();

        File uploadDir = new File(getTemporaryDirectory(),
                "test-part-header-size-" + maxPartHeaderSize + "-" + headerPadding);
        Assert.assertTrue(uploadDir.mkdirs());
        addDeleteOnTearDown(uploadDir);

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        Wrapper w = Tomcat.addServlet(ctx, "parts", new PartsServlet());
        /*
         * Tomcat.addServlet() does not process annotations so the multi-part
         * configuration has to be set explicitly. There are deliberately no
         * FileUpload level size limits so that it is maxPartHeaderSize that has
         * to reject the request.
         */
        w.setMultipartConfigElement(new MultipartConfigElement(uploadDir.getAbsolutePath(), -1, -1, 1));
        ctx.addServletMappingDecoded("/", "parts");

        if (maxPartHeaderSize != null) {
            tomcat.getConnector().setMaxPartHeaderSize(maxPartHeaderSize.intValue());
        }

        tomcat.start();

        StringBuilder body = new StringBuilder();
        body.append("--").append(BOUNDARY).append(CRLF);
        body.append("Content-Disposition: form-data; name=\"file0\"; filename=\"file0.txt\"").append(CRLF);
        body.append("Content-Type: text/plain").append(CRLF);
        if (headerPadding > 0) {
            body.append("X-Padding: ").append("p".repeat(headerPadding)).append(CRLF);
        }
        body.append(CRLF);
        body.append('X').append(CRLF);
        body.append("--").append(BOUNDARY).append("--").append(CRLF);

        Map<String,List<String>> reqHeaders = new HashMap<>();
        reqHeaders.put("Content-Type", Arrays.asList("multipart/form-data; boundary=" + BOUNDARY));

        ByteChunk out = new ByteChunk();
        int rc = postUrl(body.toString().getBytes(StandardCharsets.ISO_8859_1),
                "http://localhost:" + getPort() + "/", out, reqHeaders, null);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);

        return out.toString();
    }


    private static class PartsServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doPost(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {

            String result;
            try {
                result = "parts=" + req.getParts().size();
            } catch (IllegalStateException ise) {
                // Part headers that exceed maxPartHeaderSize surface here
                result = ise.getClass().getSimpleName() + ":" +
                        (ise.getCause() == null ? "" : ise.getCause().getClass().getSimpleName());
            }

            /*
             * The parts the container published on the internal request. A
             * request rejected for exceeding maxPartHeaderSize must publish
             * none.
             */
            Collection<?> published = ((RequestFacade) req).request.parts;

            resp.setContentType("text/plain");
            resp.setCharacterEncoding("UTF-8");
            resp.getWriter().print("RESULT:" + result + ":published=" +
                    (published == null ? "0" : Integer.toString(published.size())));
        }
    }
}
