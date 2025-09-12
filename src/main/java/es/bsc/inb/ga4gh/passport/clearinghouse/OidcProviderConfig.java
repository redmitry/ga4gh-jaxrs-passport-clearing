/*
 * Copyright (C) 2025 ELIXIR ES, Spanish National Bioinformatics Institute (INB)
 * and Barcelona Supercomputing Center (BSC)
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

package es.bsc.inb.ga4gh.passport.clearinghouse;

import jakarta.json.JsonArray;
import jakarta.json.JsonObject;
import jakarta.json.JsonString;
import jakarta.json.JsonValue;
import jakarta.security.enterprise.authentication.mechanism.http.openid.OpenIdConstant;
import java.util.stream.Collectors;

/**
 * The metadata that describes OpenId Connect Identity Provider
 * 
 * @author Dmitry Repchevsky
 */

public class OidcProviderConfig {

    public final JsonObject providerConfiguration;
    private final OidcProvidersKeys keys;
    
    public OidcProviderConfig(JsonObject providerConfiguration) {
        this.providerConfiguration = providerConfiguration;
        keys = new OidcProvidersKeys(getJwksURI());
    }

    public final String getIssuer() {
        return providerConfiguration.getString(OpenIdConstant.ISSUER, null);
    }
    
    public final String getAuthorizationEndpoint() {
        return providerConfiguration.getString(OpenIdConstant.AUTHORIZATION_ENDPOINT, null);
    }

    public final String getTokenEndpoint() {
        return providerConfiguration.getString(OpenIdConstant.TOKEN_ENDPOINT, null);
    }

    public final String getUserinfoEndpoint() {
        return providerConfiguration.getString(OpenIdConstant.USERINFO_ENDPOINT, null);
    }

    public final String getEndSessionEndpoint() {
        return providerConfiguration.getString(OpenIdConstant.END_SESSION_ENDPOINT, null);
    }

    public final String getJwksURI() {
        return providerConfiguration.getString(OpenIdConstant.JWKS_URI, null);
    }

    public final String getSubjectTypeSupported() {
        final JsonValue value = providerConfiguration.get(OpenIdConstant.SUBJECT_TYPES_SUPPORTED);
        if (value instanceof JsonArray arr) {
            return arr.stream()
                    .filter(JsonString.class::isInstance)
                    .map(JsonString.class::cast)
                    .map(JsonString::getString)
                    .collect(Collectors.joining(" "));
        }
        return null;
    }

    public final String getIdTokenSigningAlgorithmsSupported() {
        final JsonValue value = providerConfiguration.get(OpenIdConstant.TOKEN_ENDPOINT_AUTH_SIGNING_ALG_VALUES_SUPPORTED);
        if (value instanceof JsonArray arr) {
            return arr.stream()
                    .filter(JsonString.class::isInstance)
                    .map(JsonString.class::cast)
                    .map(JsonString::getString)
                    .collect(Collectors.joining(" "));
        }
        return null;
    }

    public final String getResponseTypeSupported() {
        final JsonValue value = providerConfiguration.get(OpenIdConstant.RESPONSE_TYPES_SUPPORTED);
        if (value instanceof JsonArray arr) {
            return arr.stream()
                    .filter(JsonString.class::isInstance)
                    .map(JsonString.class::cast)
                    .map(JsonString::getString)
                    .collect(Collectors.joining(" "));
        }
        return null;
    }
    
    public JsonObject getJWK(String kid) {
        return keys.getJWK(kid);
    }
}
