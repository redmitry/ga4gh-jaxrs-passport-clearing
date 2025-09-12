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
import jakarta.json.JsonNumber;
import jakarta.json.JsonObject;
import jakarta.json.JsonString;
import jakarta.json.JsonValue;
import jakarta.security.enterprise.identitystore.openid.Claims;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalInt;
import java.util.OptionalLong;

/**
 * Jakarta Security Claims implementation
 * 
 * @author Dmitry Repchevsky
 */

public class Ga4ghPassportClaims implements Claims {

    public final JsonObject claims;
    
    public Ga4ghPassportClaims(JsonObject claims) {
        this.claims = claims;
    }
    
    @Override
    public Optional<String> getStringClaim(String claim) {
        final JsonValue val = claims.get(claim);
        if (val instanceof JsonString s) {
            return Optional.of(s.getString());
        } else if (val == null) {
            return Optional.empty();
        }
        
        throw new IllegalArgumentException(
                String.format("invalid string claim type: %s", val.getValueType().name()));
    }

    @Override
    public Optional<Instant> getNumericDateClaim(String claim) {
        final JsonValue val = claims.get(claim);
        if (val instanceof JsonNumber date) {
            try {
                return Optional.of(Instant.ofEpochSecond(date.longValueExact()));
            } catch(DateTimeException ex) {
                throw new IllegalArgumentException(ex.getMessage());
            }
        } else if (val == null) {
            return Optional.empty();
        }
        
        throw new IllegalArgumentException(
                String.format("invalid numeric date claim type: %s", val.getValueType().name()));
    }

    @Override
    public List<String> getArrayStringClaim(String claim) {
        final JsonValue val = claims.get(claim);
        if (val instanceof JsonArray a) {
            return a.stream()
                    .filter(JsonString.class::isInstance)
                    .map(JsonString.class::cast)
                    .map(JsonString::getString)
                    .toList();
        } else if (val == null) {
            return Collections.EMPTY_LIST;
        }
        
        throw new IllegalArgumentException(
                String.format("invalid string array claim type: %s", val.getValueType().name()));
    }

    @Override
    public OptionalInt getIntClaim(String claim) {
        final JsonValue val = claims.get(claim);
        if (val instanceof JsonNumber n) {
            return OptionalInt.of(n.intValueExact());
        } else if (val == null) {
            return OptionalInt.empty();
        }

        throw new IllegalArgumentException(
                String.format("invalid int claim type: %s", val.getValueType().name()));
    }

    @Override
    public OptionalLong getLongClaim(String claim) {
        final JsonValue val = claims.get(claim);
        if (val instanceof JsonNumber n) {
            return OptionalLong.of(n.longValueExact());
        } else if (val == null) {
            return OptionalLong.empty();
        }

        throw new IllegalArgumentException(
                String.format("invalid int claim type: %s", val.getValueType().name()));
    }

    @Override
    public OptionalDouble getDoubleClaim(String claim) {
        final JsonValue val = claims.get(claim);
        if (val instanceof JsonNumber n) {
            return OptionalDouble.of(n.doubleValue());
        } else if (val == null) {
            return OptionalDouble.empty();
        }

        throw new IllegalArgumentException(
                String.format("invalid double claim type: %s", val.getValueType().name()));
    }

    @Override
    public Optional<Claims> getNested(String claim) {
         return Optional.ofNullable(claims.getJsonObject(claim))
                 .map(Ga4ghPassportClaims::new);
    }
    
}
