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

/**
 * @author Dmitry Repchevsky
 */

public class OidcConfig {
    
    public final static String PROVIDER_ENDPOINT_PROPERTY_NAME = "CH_OIDC_ENDPOINT";
    public final static String CLIENT_ID_PROPERTY_NAME = "CH_CLIENT_ID";
    public final static String CLIENT_SECRET_PROPERTY_NAME = "CH_CLIENT_SECRET";
    public final static String CLIENT_VERIFY_AUDIENCE_PROPERTY_NAME = "CH_VERIFY_AUDIENCE";

    public final String providerURI;
    public final String clientId;
    public final String clientSecret;
    public final Boolean verifyAudience;
 
    public OidcConfig(String providerURI, String clientId, String clientSecret,
            Boolean verifyAudience) {
        this.providerURI = providerURI;
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        this.verifyAudience = verifyAudience;
    }
}
