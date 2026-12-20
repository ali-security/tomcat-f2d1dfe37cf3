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
package org.apache.catalina.authenticator.jaspic;

import java.util.HashMap;
import java.util.Map;

import javax.security.auth.Subject;
import javax.security.auth.callback.CallbackHandler;

import jakarta.security.auth.message.AuthException;
import jakarta.security.auth.message.AuthStatus;
import jakarta.security.auth.message.MessageInfo;
import jakarta.security.auth.message.MessagePolicy;
import jakarta.security.auth.message.config.AuthConfigProvider;
import jakarta.security.auth.message.config.ServerAuthConfig;
import jakarta.security.auth.message.module.ServerAuthModule;

import org.junit.Assert;
import org.junit.Test;

/*
 * A single SimpleAuthConfigProvider may be registered for every web application. The ServerAuthConfig it returns must
 * be specific to the app context and CallbackHandler (and hence the Realm) of the web application that requested it.
 * Returning a ServerAuthConfig created for another web application would allow credentials that are only valid for
 * that other web application to be used to authenticate.
 */
public class TestSimpleAuthConfigProvider {

    private static final String SERVER_AUTH_MODULE_KEY_PREFIX =
            "org.apache.catalina.authenticator.jaspic.ServerAuthModule.";

    private static final String HANDLER_KEY = "handler";

    private static final Map<String,Object> CONFIG_PROPERTIES;
    static {
        CONFIG_PROPERTIES = new HashMap<>();
        CONFIG_PROPERTIES.put(SERVER_AUTH_MODULE_KEY_PREFIX + "1",
                TesterHandlerRecordingServerAuthModule.class.getName());
    }


    @Test
    public void testServerAuthConfigNotSharedBetweenAppContexts() throws Exception {
        AuthConfigProvider provider = new SimpleAuthConfigProvider(CONFIG_PROPERTIES, null);

        CallbackHandler handlerA = callbacks -> {
            // NO-OP
        };
        CallbackHandler handlerB = callbacks -> {
            // NO-OP
        };

        ServerAuthConfig configA = provider.getServerAuthConfig("HttpServlet", "localhost /a", handlerA);
        ServerAuthConfig configB = provider.getServerAuthConfig("HttpServlet", "localhost /b", handlerB);

        Assert.assertNotSame(configA, configB);
        Assert.assertEquals("localhost /a", configA.getAppContext());
        Assert.assertEquals("localhost /b", configB.getAppContext());

        // The modules must be initialised with the CallbackHandler of the requesting web application
        Assert.assertSame(handlerA, getModuleCallbackHandler(configA));
        Assert.assertSame(handlerB, getModuleCallbackHandler(configB));
    }


    private CallbackHandler getModuleCallbackHandler(ServerAuthConfig serverAuthConfig) throws AuthException {
        MessageInfo messageInfo = new TesterMessageInfo();
        String authContextID = serverAuthConfig.getAuthContextID(messageInfo);
        serverAuthConfig.getAuthContext(authContextID, null, null).validateRequest(messageInfo, new Subject(), null);
        return (CallbackHandler) messageInfo.getMap().get(HANDLER_KEY);
    }


    public static class TesterHandlerRecordingServerAuthModule implements ServerAuthModule {

        private CallbackHandler handler;

        @Override
        public void initialize(MessagePolicy requestPolicy, MessagePolicy responsePolicy, CallbackHandler handler,
                @SuppressWarnings("rawtypes") Map options) throws AuthException {
            this.handler = handler;
        }

        @Override
        public Class<?>[] getSupportedMessageTypes() {
            return null;
        }

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            messageInfo.getMap().put(HANDLER_KEY, handler);
            return AuthStatus.SUCCESS;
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
