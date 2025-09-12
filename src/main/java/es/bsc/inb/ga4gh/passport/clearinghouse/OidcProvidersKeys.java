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

import jakarta.json.Json;
import jakarta.json.JsonArray;
import jakarta.json.JsonObject;
import jakarta.json.JsonReader;
import jakarta.json.JsonValue;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import java.io.IOException;
import java.io.StringReader;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Stores JWT signing keys
 * 
 * @author Dmitry Repchevsky
 */

public class OidcProvidersKeys {
    
    private final String endpoint;
    private final Map<String, JsonObject> jwks;
    
    public OidcProvidersKeys(String endpoint) {
        this.endpoint = endpoint;
        jwks = new ConcurrentHashMap();
    }
    
    public JsonObject getJWK(String kid) {
        JsonObject jwk = jwks.get(kid);
        if (jwk == null) {
            final JsonArray keys = readJWKs();
            if (keys != null) {
                for (int i = 0; i < keys.size(); i++) {
                    final JsonValue value = keys.get(i);
                    if (value instanceof JsonObject o) {
                        final String key = o.getString("kid", null);
                        if (key != null) {
                            jwks.put(key, o);
                            if (jwk == null && key.equals(kid)) {
                                jwk = o;
                            }
                        }
                    }
                }
            }
        }
        return jwk;
    }
    
    private JsonArray readJWKs() {
        
        final HttpClient http_client = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.ALWAYS).build();
        
        final HttpRequest request = HttpRequest.newBuilder(URI.create(endpoint))
                .header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON).GET().build();

        try {
            final HttpResponse<String> response = http_client.send(request, 
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response != null && response.statusCode() < 300) {
                final String body = response.body();
                if (body != null) {
                    try (JsonReader reader = Json.createReader(new StringReader(body))) {
                        final JsonObject obj = reader.readObject();
                        return obj.getJsonArray("keys");
                    }
                }
            }
            Logger.getLogger(OidcProviderConfig.class.getName()).log(
                    Level.SEVERE, "invalid or no response from the identity provider", endpoint);
        } catch(IOException | InterruptedException ex) {
            Logger.getLogger(OidcProviderConfig.class.getName()).log(
                    Level.SEVERE, "error reading identity provider configuration {0}", ex.getMessage());
        }

        return null;
    }

}
