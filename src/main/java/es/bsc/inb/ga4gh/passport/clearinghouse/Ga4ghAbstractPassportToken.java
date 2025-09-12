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

import jakarta.json.JsonValue;
import jakarta.security.enterprise.authentication.mechanism.http.openid.OpenIdConstant;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.OptionalLong;
import java.util.Set;

/**
 * Jakarta Security tokens common methods implementation.
 * 
 * @author Dmitry Repchevsky
 */

public abstract class Ga4ghAbstractPassportToken {
    
    private final String token;
    private final Ga4ghPassportJwtClaims claims;
    
    public Ga4ghAbstractPassportToken(String token, Ga4ghPassportJwtClaims claims) {
        this.token = token;
        this.claims = claims;
    }
    
    public String getToken() {
        return token;
    }

    public boolean isExpired() {
        final Long exp = getExpirationTime();
        return exp == null ? false : exp < Instant.now().getEpochSecond();
    }

    public Long getIssuanceTime() {
        final OptionalLong exp = claims.getLongClaim("iat");
        return exp.isEmpty() ? null : exp.getAsLong();
    }

    public Long getExpirationTime() {
        final OptionalLong exp = claims.getLongClaim(OpenIdConstant.EXPIRATION_IDENTIFIER);
        return exp.isEmpty() ? null : exp.getAsLong();
    }
    
    public Long getExpiresIn() {
        final Long iat = getIssuanceTime();
        final Long exp = getExpirationTime();
        
        if (iat != null && exp != null) {
            return Duration.between(Instant.ofEpochSecond(iat), Instant.ofEpochSecond(exp)).getSeconds();
        }
        return null;
    }
    
    public Ga4ghPassportJwtClaims getJwtClaims() {
        return claims;
    }

    /**
     * Returns this access token payload as a map of JSON claims.
     * 
     * @return map of access token claims
     */
    public Map<String, Object> getClaims() {
        final Set<Map.Entry<String, JsonValue>> set = claims.claims.entrySet();
        return Map.ofEntries(set.toArray(Map.Entry[]::new));
    }

}
