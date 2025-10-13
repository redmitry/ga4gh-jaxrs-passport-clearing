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

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.json.JsonArray;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObject;
import jakarta.json.JsonReader;
import jakarta.json.JsonString;
import jakarta.json.JsonValue;
import jakarta.security.enterprise.authentication.mechanism.http.openid.OpenIdConstant;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.UriBuilder;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.StringReader;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.EdECPoint;
import java.security.spec.EdECPublicKeySpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.InvalidParameterSpecException;
import java.security.spec.NamedParameterSpec;
import java.security.spec.RSAPublicKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Objects;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * OAuth 2.0 tokens verifier.
 * 
 * @author Dmitry Repchevsky
 */

@ApplicationScoped
public class Ga4ghPassportClearinghouse {
    
    private static final String WELL_KNOWN_SUFFIX = "/.well-known/openid-configuration";

    @Inject
    private OidcConfig config;
    
    @Inject
    private HttpServletRequest request;
    
    // provider configuration object
    private OidcProviderConfig providerConfig;
    
    private HttpClient http_client;
    
    public Ga4ghPassportClearinghouse() {
        http_client = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.ALWAYS).build();
    }
    
    private OidcProviderConfig getOpenIdProviderConfiguration() {
        if (config == null) {
            return null;
        }
        
        synchronized(this) {
            if (providerConfig == null) {
                final JsonObject wellknown = readOpenIdProviderConfiguration(config.providerURI);
                if (wellknown != null) {
                    providerConfig = new OidcProviderConfig(wellknown);
                }
            }
        }
        
        return providerConfig;
    }
    
    private JsonObject readOpenIdProviderConfiguration(String endpoint) {

        endpoint = config.providerURI.endsWith("/") ? 
                config.providerURI.substring(0, config.providerURI.length() - 1) : config.providerURI;
       
        if (!endpoint.endsWith(WELL_KNOWN_SUFFIX)) {
            endpoint += WELL_KNOWN_SUFFIX;
        }
        
        final HttpRequest request = HttpRequest.newBuilder(URI.create(endpoint))
                .header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON).GET().build();

        
        return invoke(request);
    }
    
    public JsonObject getProviderMetadata() {
        final OidcProviderConfig cfg = getOpenIdProviderConfiguration();
        if (cfg != null) {
            return cfg.providerConfiguration;
        }
        
        if (config != null) {
            // if no provider config (yet?) at least return the issuer
            return Json.createObjectBuilder()
                    .add(OpenIdConstant.ISSUER, config.providerURI).build();
        }
        
        return null;
    }
    
    /**
     * Get userinfo claims
     * 
     * @param token access token
     * 
     * @return userinfo claims or null
     */
    public JsonObject getUserInfo(String token) {
        final OidcProviderConfig cfg = getOpenIdProviderConfiguration();
        if (cfg == null) {
            return null;
        }
        final String endpoint = cfg.getUserinfoEndpoint();
        if (endpoint == null) {
            return null;
        }
        
        final HttpRequest request = HttpRequest.newBuilder(URI.create(endpoint))
                .header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON)
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .GET().build();

        return invoke(request);
    }

    /**
     * Verifies signed GA4GH Visas found in GA4GH Passport
     * 
     * @param visas JSON Array with encoded GA4GH Visas (strings)
     * 
     * @return JSON Array with verified and decoded GA4GH Visas (objects)
     */
    public JsonArray clearVisas(JsonArray visas) {
        final JsonArrayBuilder b = Json.createArrayBuilder();
        for (int i = 0; i < visas.size(); i++) {
            final JsonValue v  = visas.get(i);
            if (v instanceof JsonString s) {
                final JsonObject visa = verify(s.getString(), true);
                if (visa != null) {
                    b.add(visa);
                }
            }
        }
        return b.build();
    }
    
    /**
     * Validates token and returns it's body if valid.
     * 
     * @param token token to validate.
     * 
     * @return token payload (claims) if valid, null otherwise.
     */
    public JsonObject verify(String token) {
        return verify(token, false);
    }
        
    private JsonObject verify(String token, boolean isVisa) {
        final OidcProviderConfig cfg = getOpenIdProviderConfiguration();
        if (cfg == null) {
            return null;
        }
        
        final String[] parts = token.split("\\.");
        if (parts.length == 3) {
            final JsonObject header = decode64(parts[0]);
            final JsonObject payload = decode64(parts[1]);
            if (header != null && payload != null) {

                // RFC 9068 'iss' REQUIRED
                final String issuer = payload.getString(OpenIdConstant.ISSUER_IDENTIFIER, null);
                if (!Objects.equals(issuer, cfg.getIssuer())) {
                    return null;
                }

                // RFC 9068 'exp' REQUIRED
                final String exp = payload.getString(OpenIdConstant.EXPIRATION_IDENTIFIER, null);
                if (exp != null) {
                    try {
                        final long time = Long.parseUnsignedLong(exp);
                        if (Instant.now().getEpochSecond() > time) {
                            return null; // token expired
                        }
                    } catch (NumberFormatException ex) {
                        return null;
                    }
                }

                // if 'verify-token-audience' is true, audience MUST either 
                // contain the same client_id as the crealinghouse
                // or be the part of the request URL (e.g. 'https://beacons.bsc.es/beacon/v2.0.0')
                if (!isVisa && Boolean.TRUE.equals(config.verifyAudience)) {
                    final JsonValue aud = payload.get(OpenIdConstant.AUDIENCE);
                    if (aud instanceof JsonString s) {
                        if (!s.getString().equals(config.clientId)) {
                            return null;
                        }
                    } else if (aud instanceof JsonArray arr) {
                        final String uri = UriBuilder.fromUri(URI.create(request.getRequestURL().toString()))
                                .replacePath(request.getContextPath())
                                .path(request.getServletPath()).build().toString();
                        int i = 0;
                        for (; i < arr.size(); i++) {
                            final String audience = arr.getString(i, null);
                            if (audience != null && 
                                (audience.equals(config.clientId) ||
                                 audience.indexOf(uri) == 0)) {
                                break;
                            }
                        }
                        if (i == arr.size()) {
                            // no audience matched
                            return null;
                        }
                    } else {
                        return null; // invalid 'aud'
                    }
                }
                        
                final String kid = header.getString("kid", null);
                if (kid == null) {
                    return null;
                }

                final String alg = JwtSigningAlgorithms.map.get(header.getString("alg", "none"));
                if (alg == null) {
                    return null;
                }
                
                final JsonObject jwk = cfg.getJWK(kid);
                if (jwk == null) {
                    return null;
                }
                
                try {
                    final byte[] signature = Base64.getUrlDecoder().decode(parts[2]);
                    if (verifySignature(token, alg, jwk, signature)) {
                        return payload;
                    }
                } catch (IllegalArgumentException ex) {
                    Logger.getLogger(Ga4ghPassportClearinghouse.class.getName()).log(
                        Level.INFO, ex.getMessage());
                }
            }
        }
        Logger.getLogger(Ga4ghPassportClearinghouse.class.getName()).log(
                Level.INFO, "invalid token");

        return null;
    }
        
    private boolean verifySignature(String token, String alg, JsonObject jwk, 
            byte[] signature) {
                
        final String kty = jwk.getString("kty", null);
        if (kty == null) {
            return false; // no key type
        }
        
        switch(kty) {
            case "EC": return verifyEC(token, alg, jwk, signature);
            case "RSA": return verifyRSA(token, alg, jwk, signature);
            case "OKP": return verifyEDDSA(token, alg, jwk, signature);
        }
        return false;
    }
    
    private boolean verifyRSA(String token, String alg, JsonObject jwk, byte[] signature) {

        final String n = jwk.getString("n", null);
        final String e = jwk.getString("e", null);
        if (n == null || e == null) {
            return false;
        }
        
        final byte[] mod = Base64.getUrlDecoder().decode(n);
        final byte[] exp = Base64.getUrlDecoder().decode(e);
        
        final RSAPublicKeySpec spec = new RSAPublicKeySpec(
                new BigInteger(1, mod), new BigInteger(1, exp));
        
        try {
            final PublicKey pub = KeyFactory.getInstance("RSA").generatePublic(spec);
            final Signature verifier = Signature.getInstance(alg);    
            verifier.initVerify(pub);
            // token = header + '.' + payload + '.' + signature
            // validate only header + '.' + payload part
            final byte[] data = token.getBytes(StandardCharsets.UTF_8);
            verifier.update(data, 0, token.lastIndexOf('.'));
            return verifier.verify(signature);
        } catch (NoSuchAlgorithmException | InvalidKeySpecException | 
                 InvalidKeyException | SignatureException ex) {
        }
        
        return false;
    }

    private boolean verifyEC(String token, String alg, JsonObject jwk, byte[] signature) {
        
        final String crv;
        switch (jwk.getString("crv", "")) {
            case "P-256": crv = "secp256r1"; break;
            case "P-384": crv = "secp384r1"; break;
            case "P-521": crv = "secp521r1"; break;
            default: return false;
        }
        
        final String x = jwk.getString("x", null);
        final String y = jwk.getString("y", null);
        
        if (x == null || y == null) {
            return false;
        }
        
        final byte[] _x = Base64.getUrlDecoder().decode(x);
        final byte[] _y = Base64.getUrlDecoder().decode(y);
        
        try {
                    
            final ECPoint ecPoint = new ECPoint(new BigInteger(1, _x), new BigInteger(1, _y));
            
            final AlgorithmParameters algorithm = AlgorithmParameters.getInstance("EC");
            algorithm.init(new ECGenParameterSpec(crv));            
            final ECParameterSpec p = algorithm.getParameterSpec(ECParameterSpec.class);
            
            final ECPublicKeySpec keySpec = new ECPublicKeySpec(ecPoint, p);

            final PublicKey pub = KeyFactory.getInstance("EC").generatePublic(keySpec);
            final Signature verifier = Signature.getInstance(alg);    
            verifier.initVerify(pub);
            final byte[] data = token.getBytes(StandardCharsets.UTF_8);
            verifier.update(data, 0, token.lastIndexOf('.'));
            return verifier.verify(signature);
        } catch (NoSuchAlgorithmException | InvalidKeySpecException | 
                 InvalidKeyException | SignatureException | InvalidParameterSpecException ex) {
            Logger.getLogger(Ga4ghPassportClearinghouse.class.getName()).log(
                    Level.SEVERE, ex.getMessage());
        }
        
        return false;

    }

    private boolean verifyEDDSA(String token, String alg, JsonObject jwk, byte[] signature) {

        final String x = jwk.getString("x", null);
        if (x == null) {
            return false;
        }

        final byte[] key = Base64.getUrlDecoder().decode(x);
        for (int i = 0, n = key.length; i < n; key[i] ^= key[--n], key[n] ^= key[i], key[i++] ^= key[n]) {}
        
        final boolean xOdd = key[0] < 0;
        key[0] &= 0x7F;

        EdECPublicKeySpec spec = new EdECPublicKeySpec(NamedParameterSpec.ED25519, 
                new EdECPoint(xOdd, new BigInteger(key)));
        try {
            final PublicKey pub = KeyFactory.getInstance("EdDSA").generatePublic(spec);
            final Signature verifier = Signature.getInstance(alg);    
            verifier.initVerify(pub);
            final byte[] data = token.getBytes(StandardCharsets.UTF_8);
            verifier.update(data, 0, token.lastIndexOf('.'));
            return verifier.verify(signature);
        } catch (NoSuchAlgorithmException | InvalidKeySpecException | 
                 InvalidKeyException | SignatureException ex) {
        }
        
        return false;
    }
    
    private JsonObject invoke(HttpRequest request) {
        try {
            final HttpResponse<String> response = http_client.send(request, 
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response != null && response.statusCode() < 300) {
                final String body = response.body();
                if (body != null) {
                    try (JsonReader reader = Json.createReader(new StringReader(body))) {
                        return reader.readObject();
                    }
                }
            }
            Logger.getLogger(Ga4ghPassportClearinghouse.class.getName()).log(
                    Level.SEVERE, "invalid or no response from the identity provider {0}", request.uri());
        } catch(IOException | InterruptedException ex) {
            Logger.getLogger(Ga4ghPassportClearinghouse.class.getName()).log(
                    Level.SEVERE, "error reading identity provider configuration {0}", ex.getMessage());
        }
        
        return null;
    }
    
    private JsonObject decode64(String encoded) {
        try {
            final byte[] json = Base64.getUrlDecoder().decode(encoded);

            try (JsonReader reader = Json.createReader(new ByteArrayInputStream(json))) {
                return reader.readObject();
            } catch (Exception ex) {
                Logger.getLogger(Ga4ghPassportClearinghouse.class.getName()).log(Level.SEVERE, ex.getMessage(), ex);
            }
        } catch(IllegalArgumentException ex) {
            Logger.getLogger(Ga4ghPassportClearinghouse.class.getName()).log(Level.SEVERE, ex.getMessage(), ex);
        }
        return null;
    }
}
