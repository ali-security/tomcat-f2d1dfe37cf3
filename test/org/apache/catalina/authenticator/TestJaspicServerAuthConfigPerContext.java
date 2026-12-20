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
package org.apache.catalina.authenticator;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import javax.security.auth.Subject;
import javax.security.auth.callback.Callback;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.callback.UnsupportedCallbackException;

import jakarta.security.auth.message.AuthException;
import jakarta.security.auth.message.AuthStatus;
import jakarta.security.auth.message.MessageInfo;
import jakarta.security.auth.message.MessagePolicy;
import jakarta.security.auth.message.callback.PasswordValidationCallback;
import jakarta.security.auth.message.config.AuthConfigFactory;
import jakarta.security.auth.message.module.ServerAuthModule;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.authenticator.jaspic.SimpleAuthConfigProvider;
import org.apache.catalina.startup.TesterMapRealm;
import org.apache.catalina.startup.TesterServlet;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/*
 * When a single JASPIC provider is registered for all web applications, each web application must use a
 * ServerAuthConfig created with its own CallbackHandler (and hence its own Realm). If the ServerAuthConfig created for
 * the first web application to use JASPIC is shared with the others, credentials that are only valid for the first web
 * application can be used to authenticate to every other web application.
 */
public class TestJaspicServerAuthConfigPerContext extends TomcatBaseTest {

    private static final String SERVER_AUTH_MODULE_KEY_PREFIX =
            "org.apache.catalina.authenticator.jaspic.ServerAuthModule.";

    private static final String CONTEXT_A = "/a";
    private static final String USER_A = "userA";
    private static final String PWD_A = "pwdA";

    private static final String CONTEXT_B = "/b";
    private static final String USER_B = "userB";
    private static final String PWD_B = "pwdB";

    private String registrationId;


    @Test
    public void testOtherContextCredentialsRejectedFirstContextAUsed() throws Exception {
        // Context A initialises its JASPIC configuration first
        doTest(CONTEXT_A, USER_A, PWD_A, HttpServletResponse.SC_OK);
        // Credentials that are only valid for context A must not be accepted by context B
        doTest(CONTEXT_B, USER_A, PWD_A, HttpServletResponse.SC_UNAUTHORIZED);
        // Credentials that are valid for context B must be accepted by context B
        doTest(CONTEXT_B, USER_B, PWD_B, HttpServletResponse.SC_OK);
        // Credentials that are only valid for context B must not be accepted by context A
        doTest(CONTEXT_A, USER_B, PWD_B, HttpServletResponse.SC_UNAUTHORIZED);
    }


    @Test
    public void testOtherContextCredentialsRejectedFirstContextBUsed() throws Exception {
        // Context B initialises its JASPIC configuration first
        doTest(CONTEXT_B, USER_B, PWD_B, HttpServletResponse.SC_OK);
        // Credentials that are only valid for context B must not be accepted by context A
        doTest(CONTEXT_A, USER_B, PWD_B, HttpServletResponse.SC_UNAUTHORIZED);
        // Credentials that are valid for context A must be accepted by context A
        doTest(CONTEXT_A, USER_A, PWD_A, HttpServletResponse.SC_OK);
        // Credentials that are only valid for context A must not be accepted by context B
        doTest(CONTEXT_B, USER_A, PWD_A, HttpServletResponse.SC_UNAUTHORIZED);
    }


    @Test
    public void testNoCredentials() throws Exception {
        doTest(CONTEXT_A, null, null, HttpServletResponse.SC_UNAUTHORIZED);
        doTest(CONTEXT_B, null, null, HttpServletResponse.SC_UNAUTHORIZED);
    }


    @Test
    public void testRegistrationRemoved() throws Exception {
        doTest(CONTEXT_A, null, null, HttpServletResponse.SC_UNAUTHORIZED);
        doTest(CONTEXT_B, USER_B, PWD_B, HttpServletResponse.SC_OK);

        // Removing the registration notifies the authenticators which must then stop using JASPIC
        Assert.assertTrue(AuthConfigFactory.getFactory().removeRegistration(registrationId));
        registrationId = null;

        doTest(CONTEXT_A, null, null, HttpServletResponse.SC_OK);
        doTest(CONTEXT_B, null, null, HttpServletResponse.SC_OK);
    }


    private void doTest(String contextPath, String user, String pwd, int expectedRc) throws Exception {
        Map<String,List<String>> reqHeaders = new HashMap<>();
        if (user != null) {
            List<String> auth = new ArrayList<>();
            auth.add("Basic " + Base64.getEncoder().encodeToString(
                    (user + ":" + pwd).getBytes(StandardCharsets.ISO_8859_1)));
            reqHeaders.put("Authorization", auth);
        }

        ByteChunk bc = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + contextPath + "/protected", bc, reqHeaders, null);

        Assert.assertEquals(expectedRc, rc);
        if (expectedRc == HttpServletResponse.SC_OK) {
            Assert.assertEquals("OK", bc.toString());
        }
    }


    @Override
    public void setUp() throws Exception {
        super.setUp();

        // Register a single provider for every web application
        Map<String,Object> properties = new HashMap<>();
        properties.put(SERVER_AUTH_MODULE_KEY_PREFIX + "1", TesterBasicServerAuthModule.class.getName());
        registrationId = AuthConfigFactory.getFactory().registerConfigProvider(
                new SimpleAuthConfigProvider(properties, null), "HttpServlet", null, "Test provider");

        Tomcat tomcat = getTomcatInstance();
        addContext(tomcat, CONTEXT_A, USER_A, PWD_A);
        addContext(tomcat, CONTEXT_B, USER_B, PWD_B);
        tomcat.start();
    }


    @Override
    public void tearDown() throws Exception {
        try {
            super.tearDown();
        } finally {
            if (registrationId != null) {
                AuthConfigFactory.getFactory().removeRegistration(registrationId);
                registrationId = null;
            }
        }
    }


    private static void addContext(Tomcat tomcat, String contextPath, String user, String pwd) {
        Context ctx = tomcat.addContext(contextPath, null);

        Tomcat.addServlet(ctx, "TesterServlet", new TesterServlet());
        ctx.addServletMappingDecoded("/protected", "TesterServlet");

        // Each web application has its own Realm with its own users
        TesterMapRealm realm = new TesterMapRealm();
        realm.addUser(user, pwd);
        realm.addUserRole(user, "role");
        ctx.setRealm(realm);

        ctx.getPipeline().addValve(new NonLoginAuthenticator());
    }


    /*
     * Minimal BASIC style authentication module that validates the provided credentials using the CallbackHandler it
     * was initialised with.
     */
    public static class TesterBasicServerAuthModule implements ServerAuthModule {

        private volatile CallbackHandler handler;

        @Override
        public void initialize(MessagePolicy requestPolicy, MessagePolicy responsePolicy, CallbackHandler handler,
                @SuppressWarnings("rawtypes") Map options) throws AuthException {
            this.handler = handler;
        }

        @Override
        public Class<?>[] getSupportedMessageTypes() {
            return new Class[] { HttpServletRequest.class, HttpServletResponse.class };
        }

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            HttpServletRequest request = (HttpServletRequest) messageInfo.getRequestMessage();
            HttpServletResponse response = (HttpServletResponse) messageInfo.getResponseMessage();

            String authorization = request.getHeader("Authorization");
            if (authorization != null && authorization.startsWith("Basic ")) {
                String decoded = new String(Base64.getDecoder().decode(authorization.substring(6)),
                        StandardCharsets.ISO_8859_1);
                int colon = decoded.indexOf(':');
                if (colon > 0) {
                    PasswordValidationCallback pvc = new PasswordValidationCallback(clientSubject,
                            decoded.substring(0, colon), decoded.substring(colon + 1).toCharArray());
                    try {
                        handler.handle(new Callback[] { pvc });
                    } catch (IOException | UnsupportedCallbackException e) {
                        AuthException ae = new AuthException();
                        ae.initCause(e);
                        throw ae;
                    }
                    if (pvc.getResult()) {
                        return AuthStatus.SUCCESS;
                    }
                }
            }

            response.setHeader("WWW-Authenticate", "Basic realm=\"test\"");
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            return AuthStatus.SEND_FAILURE;
        }

        @Override
        public AuthStatus secureResponse(MessageInfo messageInfo, Subject serviceSubject) throws AuthException {
            return AuthStatus.SEND_SUCCESS;
        }

        @Override
        public void cleanSubject(MessageInfo messageInfo, Subject subject) throws AuthException {
            // NO-OP
        }
    }
}
