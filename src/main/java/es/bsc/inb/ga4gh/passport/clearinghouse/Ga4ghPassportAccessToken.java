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

import jakarta.security.enterprise.authentication.mechanism.http.openid.OpenIdConstant;
import jakarta.security.enterprise.identitystore.openid.AccessToken;
import jakarta.security.enterprise.identitystore.openid.Scope;

/**
 * Jakarta Security AccessToken implementation
 * 
 * @author Dmitry Repchevsky
 */

public class Ga4ghPassportAccessToken extends Ga4ghAbstractPassportToken
        implements AccessToken {

    public Ga4ghPassportAccessToken(String token, Ga4ghPassportJwtClaims claims) {
        super(token, claims);
    }
    
    @Override
    public boolean isJWT() {
        return true;
    }

    @Override
    public Object getClaim(String key) {
        return getJwtClaims().claims.get(key);
    }
    
    @Override
    public Scope getScope() {
        return new Scope(getJwtClaims().getArrayStringClaim(OpenIdConstant.SCOPE));
    }

    @Override
    public Type getType() {
        return Type.BEARER;
    }
    
}
