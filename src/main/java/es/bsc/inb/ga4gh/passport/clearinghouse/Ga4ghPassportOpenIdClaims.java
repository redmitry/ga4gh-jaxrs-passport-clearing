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
import jakarta.security.enterprise.identitystore.openid.OpenIdClaims;
import java.util.Optional;

/**
 * Jakarta Security OpenIdClaims implementation
 * 
 * @author Dmitry Repchevsky
 */

public class Ga4ghPassportOpenIdClaims extends Ga4ghPassportClaims
        implements OpenIdClaims {

    public Ga4ghPassportOpenIdClaims(JsonObject claims) {
        super(claims);
    }
    
    @Override
    public String getSubject() {
        return claims.getString(OpenIdConstant.SUBJECT_IDENTIFIER, null);
    }

    @Override
    public Optional<String> getName() {
        return getStringClaim(OpenIdConstant.SUBJECT_IDENTIFIER);
    }

    @Override
    public Optional<String> getFamilyName() {
        return getStringClaim(OpenIdConstant.FAMILY_NAME);
    }

    @Override
    public Optional<String> getGivenName() {
        return getStringClaim(OpenIdConstant.GIVEN_NAME);
    }

    @Override
    public Optional<String> getMiddleName() {
        return getStringClaim(OpenIdConstant.MIDDLE_NAME);
    }

    @Override
    public Optional<String> getNickname() {
        return getStringClaim(OpenIdConstant.NICKNAME);
    }

    @Override
    public Optional<String> getPreferredUsername() {
        return getStringClaim(OpenIdConstant.PREFERRED_USERNAME);
    }

    @Override
    public Optional<String> getProfile() {
        return getStringClaim(OpenIdConstant.PROFILE);
    }

    @Override
    public Optional<String> getPicture() {
        return getStringClaim(OpenIdConstant.PICTURE);
    }

    @Override
    public Optional<String> getGender() {
        return getStringClaim(OpenIdConstant.GENDER);
    }

    @Override
    public Optional<String> getBirthdate() {
        return getStringClaim(OpenIdConstant.BIRTHDATE);
    }

    @Override
    public Optional<String> getZoneinfo() {
        return getStringClaim(OpenIdConstant.ZONEINFO);
    }

    @Override
    public Optional<String> getLocale() {
        return getStringClaim(OpenIdConstant.LOCALE);
    }

    @Override
    public Optional<String> getUpdatedAt() {
        return getStringClaim(OpenIdConstant.UPDATED_AT);
    }

    @Override
    public Optional<String> getEmail() {
        return getStringClaim(OpenIdConstant.EMAIL);
    }

    @Override
    public Optional<String> getEmailVerified() {
        return getStringClaim(OpenIdConstant.EMAIL_VERIFIED);
    }

    @Override
    public Optional<String> getAddress() {
        return getStringClaim(OpenIdConstant.ADDRESS);
    }

    @Override
    public Optional<String> getPhoneNumber() {
        return getStringClaim(OpenIdConstant.PHONE_NUMBER);
    }

    @Override
    public Optional<String> getPhoneNumberVerified() {
        return getStringClaim(OpenIdConstant.PHONE_NUMBER_VERIFIED);
    }

    @Override
    public Optional<String> getWebsite() {
        return getStringClaim(OpenIdConstant.WEBSITE);
    }
}
