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

import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.json.JsonStructure;
import jakarta.json.JsonValue;
import jakarta.servlet.ServletContext;
import java.io.InputStream;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * CDI OidcConfig producer that reads "/WEB-INF/oidc.json" configuration (WildFly format).
 * 
 * @author Dmitry Repchevsky
 */

@ApplicationScoped
public class OidcConfigProducer {
    
    public final static String CONFIG_FILE = "/WEB-INF/oidc.json";
    
    @Inject
    private ServletContext ctx;
    
    private OidcConfig cfg;
    
    @PostConstruct
    public void init() {
        
        String provider_url = null;
        String client_id = null;
        String client_secret = null;
        String verify_audience_value = null;

        try(InputStream in = ctx.getResourceAsStream(CONFIG_FILE)) {
            if (in == null) {
                Logger.getLogger(OidcConfigProducer.class.getName()).log(
                        Level.INFO, "no oidc config file found: {0}", CONFIG_FILE);
            } else {
                final JsonStructure json = Json.createReader(in).read();
                if (json instanceof JsonObject o) {
                        provider_url = o.getString("provider-url", null);
                        client_id = o.getString("client-id", null);

                    if (provider_url != null && client_id != null) {
                            final JsonValue credentials_value = o.get("credentials");
                            client_secret = 
                                    credentials_value instanceof JsonObject credentials 
                                    ? credentials.getString("secret", null) : null;

                        verify_audience_value = Boolean.toString(o.getBoolean("verify-token-audience", false));
                    }
                } else {
                    Logger.getLogger(OidcConfigProducer.class.getName()).log(
                        Level.INFO, "invalid oidc config file: {0}", CONFIG_FILE);
                }
            }
        } catch (Exception ex) {
            Logger.getLogger(OidcConfigProducer.class.getName()).log(
                Level.INFO, "error processing oidc config file {0}", CONFIG_FILE);
        }

        provider_url = System.getenv().getOrDefault(OidcConfig.PROVIDER_ENDPOINT_PROPERTY_NAME, provider_url);
        client_id = System.getenv().getOrDefault(OidcConfig.CLIENT_ID_PROPERTY_NAME, client_id);
        client_secret = System.getenv().getOrDefault(OidcConfig.CLIENT_SECRET_PROPERTY_NAME, client_secret);
        verify_audience_value = System.getenv().getOrDefault(OidcConfig.CLIENT_VERIFY_AUDIENCE_PROPERTY_NAME, verify_audience_value);

        if (provider_url != null && client_id != null) {
            cfg = new OidcConfig(provider_url, client_id, client_secret, Boolean.valueOf(verify_audience_value));
        } else {
            Logger.getLogger(OidcConfigProducer.class.getName()).log(
                Level.WARNING, "no configuration for identity provider");            
        }
    }
    
    @Produces
    public OidcConfig getOidcConfig() {
        return cfg;
    }
}
