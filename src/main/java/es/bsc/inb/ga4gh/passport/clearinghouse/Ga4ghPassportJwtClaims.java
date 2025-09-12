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

import jakarta.json.JsonObject;
import jakarta.security.enterprise.authentication.mechanism.http.openid.OpenIdConstant;
import jakarta.security.enterprise.identitystore.openid.JwtClaims;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

/**
 * Jakarta Security JwtClaims implementation
 * 
 * @author Dmitry Repchevsky
 */

public class Ga4ghPassportJwtClaims extends Ga4ghPassportClaims 
        implements JwtClaims {
    
    public Ga4ghPassportJwtClaims(JsonObject claims) {
        super(claims);
    }

    @Override
    public Optional<String> getIssuer() {
        try {
            return getStringClaim(OpenIdConstant.ISSUER_IDENTIFIER);
        } catch (IllegalArgumentException ex) {}
        
        return Optional.empty();
    }

    @Override
    public Optional<String> getSubject() {
        try {
            return getStringClaim(OpenIdConstant.SUBJECT_IDENTIFIER);
        } catch (IllegalArgumentException ex) {}
        
        return Optional.empty();
    }

    @Override
    public List<String> getAudience() {
        try {
            return getArrayStringClaim(OpenIdConstant.AUDIENCE);
        } catch (IllegalArgumentException ex) {}
        
        return Collections.EMPTY_LIST;
    }

    @Override
    public Optional<Instant> getExpirationTime() {
        try {
            return getNumericDateClaim("exp");
        } catch (IllegalArgumentException ex) {}
        
        return Optional.empty();
    }

    @Override
    public boolean isExpired(Clock clock, boolean required, Duration skew) {
        final Optional<Instant> exp = getExpirationTime();
        if (exp.isPresent()) {
            return Duration.between(exp.get(), Instant.now(clock)).compareTo(skew) < 0;
        }
        return required;        
    }

    @Override
    public Optional<Instant> getNotBeforeTime() {
        return getNumericDateClaim("nbf");
    }

    @Override
    public boolean isBeforeValidity(Clock clock, boolean required, Duration skew) {
        final Optional<Instant> nbf = getNotBeforeTime();
        if (nbf.isPresent()) {
            return Duration.between(Instant.now(clock), nbf.get()).compareTo(skew) > 0;
        }
        return required;        

    }

    @Override
    public boolean isValid() {
        final Clock clock = Clock.systemDefaultZone();
        final Duration skew = Duration.ofMinutes(1);
        return isExpired(clock, false, skew) |
               isBeforeValidity(clock, false, skew);
    }

    @Override
    public Optional<Instant> getIssuedAt() {
        return getNumericDateClaim("iat");
    }

    @Override
    public Optional<String> getJwtId() {
        return getStringClaim("jti");
    }
}
