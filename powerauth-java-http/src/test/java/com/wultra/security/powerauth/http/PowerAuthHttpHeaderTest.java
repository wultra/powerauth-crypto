/*
 * PowerAuth Crypto Library
 * Copyright 2018 Wultra s.r.o.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.wultra.security.powerauth.http;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

public class PowerAuthHttpHeaderTest {

    @Test
    public void testAuthorizationHeaders() {
        String prefix = "PowerAuth pa_activation_id=\"activation\", pa_application_key=\"application\", pa_nonce=\"nonce\", ";
        String legacy = prefix + "pa_signature_type=\"type\", pa_signature=\"code\", pa_version=\"3.3\"";
        assertEquals(legacy, new PowerAuthAuthorizationHttpHeader(
                "activation", "application", "code", "type", "nonce", "data", "3.3").buildHttpHeader());

        String current = prefix + "pa_auth_code_type=\"type\", pa_auth_code=\"code\"";
        for (String clientData : new String[]{null, ""}) {
            assertEquals(current + ", pa_version=\"4.0\"", new PowerAuthAuthorizationHttpHeader(
                    "activation", "application", "code", "type", "nonce", clientData, "4.0").buildHttpHeader());
        }
        String withData = current + ", pa_client_data=\"data\", pa_version=\"4.0\"";
        assertEquals(withData, new PowerAuthAuthorizationHttpHeader(
                "activation", "application", "code", "type", "nonce", "data", "4.0").buildHttpHeader());
        assertEquals(withData, new PowerAuthAuthorizationHttpHeader().fromValue(withData).buildHttpHeader());
    }

    @Test
    public void testEncryptionHeaders() {
        String withoutActivation = "PowerAuth application_key=\"application\", version=\"4.0\"";
        for (String activationId : new String[]{null, ""}) {
            assertEquals(withoutActivation, new PowerAuthEncryptionHttpHeader(
                    "application", activationId, "4.0").buildHttpHeader());
        }
        String withActivation = "PowerAuth application_key=\"application\", activation_id=\"activation\", version=\"4.0\"";
        assertEquals(withActivation, new PowerAuthEncryptionHttpHeader(
                "application", "activation", "4.0").buildHttpHeader());
        assertEquals(withActivation, new PowerAuthEncryptionHttpHeader().fromValue(withActivation).buildHttpHeader());
    }

    @Test
    public void testTokenHeader() {
        String expected = "PowerAuth token_id=\"id\", token_digest=\"digest\", nonce=\"nonce\", timestamp=\"123\", version=\"4.0\"";
        assertEquals(expected, new PowerAuthTokenHttpHeader("id", "digest", "nonce", "123", "4.0").buildHttpHeader());
        assertEquals(expected, new PowerAuthTokenHttpHeader().fromValue(expected).buildHttpHeader());
    }
}
