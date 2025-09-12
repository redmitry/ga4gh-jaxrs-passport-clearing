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

import jakarta.annotation.PostConstruct;
import jakarta.annotation.Priority;
import jakarta.enterprise.context.RequestScoped;
import jakarta.enterprise.inject.Alternative;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.json.JsonArray;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObject;
import jakarta.json.JsonValue;
import jakarta.security.enterprise.authentication.mechanism.http.openid.OpenIdConstant;
import jakarta.security.enterprise.identitystore.openid.OpenIdContext;
import jakarta.ws.rs.core.HttpHeaders;
import java.util.Arrays;
import java.util.List;

/**
 * GA4GH alternative OpenIdContext which replaces the standard JEE Security producer.
 * 
 * Applications that include the GA4GH Clearinghouse will get tampered OpenIdContext
 * where "ga4gh_passport_v1" claim will contain 'cleaned' GA4GH Visas - only validated 
 * visas will be presented. Also they will be decoded - "ga4gh_passport_v1" will 
 * contain "ga4gh_visa_v1" payloads instead of encoded JWT tokens.
 * 
 * @author Dmitry Repchevsky
 */

@Alternative
@Priority(Integer.MAX_VALUE)
@RequestScoped
public class Ga4ghPassportOpenIdContextProducer {
    
    @Inject
    private HttpHeaders headers;
    
    @Inject
    private Ga4ghPassportClearinghouse clearinghouse;
    
    private Ga4ghPassportOpenIdContext ctx;
    
    @PostConstruct
    public void init() {
        final List<String> auths = headers.getRequestHeader(HttpHeaders.AUTHORIZATION);
        for (String auth : auths) {
            if (auth != null && auth.toLowerCase().startsWith("bearer ")) {
                final String token = auth.substring("bearer ".length());
                JsonObject claims = clearinghouse.verify(token);
                if (claims != null) {
                    // token signature validated
                    if (ctx == null) {
                        ctx = new Ga4ghPassportOpenIdContext();
                    }
                    
                    final String typ = claims.getString("typ", null);
                    if ("Refresh".equals(typ)) {
                        ctx.setRefreshToken(new Ga4ghPassportRefreshToken(token));
                    } else if ("ID".equals(typ)) {
                        final Ga4ghPassportJwtClaims gwtClaims = new Ga4ghPassportJwtClaims(claims);
                        if (gwtClaims.isValid()) {
                            ctx.setIdentityToken(
                                    new Ga4ghPassportIdentityToken(token, gwtClaims));
                        }
                    } else {
                        JsonArray visas = null;
                        JsonValue passport = claims.get("ga4gh_passport_v1");
                        if (passport instanceof JsonArray arr) {
                            visas = clearinghouse.clearVisas(arr);
                        } else if (passport == null) {
                            final String scope = claims.getString(OpenIdConstant.SCOPE, "");
                            final String[] scopes = scope.split(" ");
                            if (Arrays.stream(scopes).anyMatch("ga4gh_passport_v1"::equals)) {
                                // do not have passport, but have 'ga4gh_passport_v1' scope
                                if (Arrays.stream(scopes).anyMatch("openid"::equals)) {
                                    // try 'userinfo' endpoint to get the passport
                                    final JsonObject userInfo = clearinghouse.getUserInfo(token);
                                    if (userInfo != null) {
                                        passport = userInfo.get("ga4gh_passport_v1");
                                        if (passport instanceof JsonArray arr) {
                                            visas = clearinghouse.clearVisas(arr);
                                        }
                                    }
                                }
                                if (visas == null) {
                                    // try token exchange (Passport 1.2)
                                    
                                }
                            }
                        }
                        
                        if (passport != null) {
                            // tamper it.
                            final JsonArrayBuilder v = visas == null 
                                    ? Json.createArrayBuilder() : Json.createArrayBuilder(visas);
                            claims = Json.createObjectBuilder(claims).add("ga4gh_passport_v1", v).build();
                        }
                        
                        final Ga4ghPassportJwtClaims gwtClaims = new Ga4ghPassportJwtClaims(claims);
                        
                        // check expiration, validity, etc...
                        if (gwtClaims.isValid()) {
                            ctx.setAccessToken(new Ga4ghPassportAccessToken(token, gwtClaims));
                        }
                    }
                }
            }
        }
    }
    
    @Produces
    @RequestScoped
    public OpenIdContext getOpenIdContext() {
        return ctx;
    }
}
