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
import jakarta.security.enterprise.identitystore.openid.AccessToken;
import jakarta.security.enterprise.identitystore.openid.IdentityToken;
import jakarta.security.enterprise.identitystore.openid.OpenIdContext;
import jakarta.security.enterprise.identitystore.openid.RefreshToken;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.Optional;

/**
 * @author Dmitry Repchevsky
 */

public class Ga4ghPassportOpenIdContext implements OpenIdContext {

    private Ga4ghPassportIdentityToken identityToken;
    private Ga4ghPassportAccessToken accessToken;
    private Ga4ghPassportRefreshToken refreshToken;
    
    // this claims are from the userinfo endpoint (if called)
    private Ga4ghPassportOpenIdClaims claims;
    
    private JsonObject providerMetadata;

    @Override
    public String getSubject() {
        if (identityToken != null &&
            identityToken.getJwtClaims().getSubject().isPresent()) {
            return identityToken.getJwtClaims().getSubject().get();
        }
        
        if (accessToken != null &&
            accessToken.getJwtClaims().getSubject().isPresent()) {
            return accessToken.getJwtClaims().getSubject().get();
        }

        return claims != null ? claims.getSubject() : null;
    }

    @Override
    public String getTokenType() {
        return "Bearer";
    }

    @Override
    public AccessToken getAccessToken() {
        return accessToken;
    }

    void setAccessToken(Ga4ghPassportAccessToken accessToken) {
        this.accessToken = accessToken;
    }
    
    @Override
    public IdentityToken getIdentityToken() {
        return identityToken;
    }

    void setIdentityToken(Ga4ghPassportIdentityToken identityToken) {
        this.identityToken = identityToken;
    }

    @Override
    public Optional<RefreshToken> getRefreshToken() {
        return Optional.ofNullable(refreshToken);
    }

    void setRefreshToken(Ga4ghPassportRefreshToken refreshToken) {
        this.refreshToken = refreshToken;
    }
    
    /**
     * Unlike standard Jakarta Security we do not get tokens via authorization
     * and do not have 'expires_in', so method calculates expiration using 'iat'
     * and 'exp' claims.
     * 
     * @return the lifetime of the token in seconds.
     */
    @Override
    public Optional<Long> getExpiresIn() {
        if (accessToken != null) {
            final Long exp = accessToken.getExpiresIn();
            if (exp != null) {
                return Optional.of(exp);
            }
        }
        
        if (identityToken != null) {
            return Optional.ofNullable(accessToken.getExpiresIn());
        }
        
        return Optional.empty();
    }

    @Override
    public JsonObject getClaimsJson() {
        return claims == null ? null : claims.claims;
    }

    @Override
    public Ga4ghPassportOpenIdClaims getClaims() {
        return claims;
    }

    protected void setClaims(Ga4ghPassportOpenIdClaims claims) {
        this.claims = claims;
    }

    @Override
    public JsonObject getProviderMetadata() {
        return providerMetadata;
    }

    void setProviderMetadata(JsonObject providerMetadata) {
        this.providerMetadata = providerMetadata;
    }
    
    @Override
    public <T> Optional<T> getStoredValue(HttpServletRequest request, HttpServletResponse response, String key) {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }
    
}
