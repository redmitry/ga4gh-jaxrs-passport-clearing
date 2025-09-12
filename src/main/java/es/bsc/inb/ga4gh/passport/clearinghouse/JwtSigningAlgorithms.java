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

import java.util.Map;

/**
 * Keeps a mapping between JWT "alg" and Java JCA Signature algorithms names.
 * 
 * @author Dmitry Repchevsky
 */

public class JwtSigningAlgorithms {
 
    public final static Map<String, String> map;
    
    static {
        map = Map.ofEntries(
            Map.entry("HS256", "HmacSHA256"),
            Map.entry("HS384", "HmacSHA384"),
            Map.entry("HS512", "HmacSHA512"),
            Map.entry("RS256", "SHA256withRSA"),
            Map.entry("RS384", "SHA384withRSA"),
            Map.entry("RS512", "SHA512withRSA"),
            Map.entry("PS256", "RSASSA-PSS"),
            Map.entry("PS384", "RSASSA-PSS"),
            Map.entry("PS512", "RSASSA-PSS"),
            Map.entry("ES256", "SHA256withECDSAinP1363Format"), // plain (not DER format)
            Map.entry("ES384", "SHA384withECDSAinP1363Format"), // plain (not DER format)
            Map.entry("ES512", "SHA512withECDSAinP1363Format"), // plain (not DER format)
            Map.entry("EdDSA", "Ed25519")
        );
    }
}
