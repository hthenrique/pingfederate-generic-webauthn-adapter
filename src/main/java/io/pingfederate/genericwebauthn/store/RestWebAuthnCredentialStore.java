package io.pingfederate.genericwebauthn.store;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jdk8.Jdk8Module;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import com.yubico.webauthn.data.PublicKeyCredentialType;
import com.yubico.webauthn.data.exception.Base64UrlException;
import io.pingfederate.genericwebauthn.config.GenericWebAuthnConfig;
import io.pingfederate.genericwebauthn.model.StoredWebAuthnCredential;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * REST API-backed {@link WebAuthnCredentialStore} for integrating with any external
 * microservice or credential store over HTTP/HTTPS JSON.
 *
 * Expected endpoints under {baseUrl}:
 * - GET    /credentials?username={u}         -> JSON array of StoredWebAuthnCredential
 * - POST   /credentials                      -> JSON body StoredWebAuthnCredential
 * - PATCH  /credentials/{credentialId}       -> JSON body {"username": "...", "signatureCount": N, "lastUsedAt": "..."}
 * - DELETE /credentials?username={u}         -> JSON body {"deleted": N} (or 200/204)
 * - GET    /users/by-handle/{userHandle}     -> JSON body {"username": "..."}
 * - GET    /credentials/lookup?credentialId={id}&amp;userHandle={h} -> JSON array or object of StoredWebAuthnCredential
 */
public class RestWebAuthnCredentialStore implements WebAuthnCredentialStore {

    private static final Log log = LogFactory.getLog(RestWebAuthnCredentialStore.class);
    private static final ObjectMapper MAPPER = new ObjectMapper()
            .registerModule(new Jdk8Module())
            .registerModule(new JavaTimeModule());

    private final GenericWebAuthnConfig config;
    private final HttpClient httpClient;
    private final String baseUrl;
    private final Duration timeout;

    public RestWebAuthnCredentialStore(GenericWebAuthnConfig config) {
        this(config, HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(config.getRestTimeoutSeconds()))
                .build());
    }

    public RestWebAuthnCredentialStore(GenericWebAuthnConfig config, HttpClient httpClient) {
        this.config = config;
        this.httpClient = httpClient;
        String raw = config.getRestBaseUrl() == null ? "" : config.getRestBaseUrl().trim();
        this.baseUrl = raw.endsWith("/") ? raw.substring(0, raw.length() - 1) : raw;
        this.timeout = Duration.ofSeconds(config.getRestTimeoutSeconds());
    }

    @Override
    public List<StoredWebAuthnCredential> findByUsername(String username) {
        if (username == null || username.isBlank() || baseUrl.isEmpty()) {
            return Collections.emptyList();
        }
        try {
            HttpRequest req = requestBuilder("/credentials?username=" + urlEncode(username))
                    .GET()
                    .build();
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() == 404) {
                return Collections.emptyList();
            }
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                throw new IllegalStateException("REST API returned status " + resp.statusCode());
            }
            return MAPPER.readValue(resp.body(), new TypeReference<>() {});
        } catch (Exception e) {
            log.error("REST findByUsername failed.", e);
            throw new IllegalStateException("REST credential read failed.", e);
        }
    }

    @Override
    public void saveCredential(StoredWebAuthnCredential credential) {
        try {
            HttpRequest req = requestBuilder("/credentials")
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(credential.toJson()))
                    .build();
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                throw new IllegalStateException("REST saveCredential returned status " + resp.statusCode());
            }
        } catch (Exception e) {
            log.error("REST saveCredential failed.", e);
            throw new IllegalStateException("REST credential write failed.", e);
        }
    }

    @Override
    public void updateSignatureCount(String username, String credentialIdBase64Url, long newCount, Instant usedAt) {
        try {
            String payload = MAPPER.writeValueAsString(Map.of(
                    "username", username,
                    "signatureCount", newCount,
                    "lastUsedAt", (usedAt != null ? usedAt : Instant.now()).toString()
            ));
            HttpRequest req = requestBuilder("/credentials/" + urlEncode(credentialIdBase64Url))
                    .header("Content-Type", "application/json")
                    .method("PATCH", HttpRequest.BodyPublishers.ofString(payload))
                    .build();
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                throw new IllegalStateException("REST updateSignatureCount returned status " + resp.statusCode());
            }
        } catch (Exception e) {
            log.error("REST updateSignatureCount failed.", e);
            throw new IllegalStateException("REST signature count update failed.", e);
        }
    }

    @Override
    public int deleteCredentialsByUsername(String username) {
        if (username == null || username.isBlank()) {
            return 0;
        }
        try {
            HttpRequest req = requestBuilder("/credentials?username=" + urlEncode(username))
                    .DELETE()
                    .build();
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() == 404) {
                return 0;
            }
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                throw new IllegalStateException("REST delete returned status " + resp.statusCode());
            }
            if (resp.body() != null && !resp.body().isBlank()) {
                Map<String, Object> body = MAPPER.readValue(resp.body(), new TypeReference<>() {});
                Object deleted = body.get("deleted");
                if (deleted instanceof Number n) {
                    return n.intValue();
                }
            }
            return 1;
        } catch (Exception e) {
            log.error("REST deleteCredentialsByUsername failed.", e);
            throw new IllegalStateException("REST delete failed.", e);
        }
    }

    @Override
    public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
        Set<PublicKeyCredentialDescriptor> set = new LinkedHashSet<>();
        for (StoredWebAuthnCredential c : findByUsername(username)) {
            try {
                set.add(PublicKeyCredentialDescriptor.builder()
                        .id(ByteArray.fromBase64Url(c.getCredentialIdBase64Url()))
                        .type(PublicKeyCredentialType.PUBLIC_KEY)
                        .build());
            } catch (Base64UrlException e) {
                log.warn("Invalid credentialId in REST response for " + username, e);
            }
        }
        return set;
    }

    @Override
    public Optional<ByteArray> getUserHandleForUsername(String username) {
        return findByUsername(username).stream()
                .findFirst()
                .map(c -> {
                    try {
                        return ByteArray.fromBase64Url(c.getUserHandleBase64Url());
                    } catch (Base64UrlException e) {
                        throw new IllegalStateException("Invalid userHandle in REST response", e);
                    }
                });
    }

    @Override
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        if (userHandle == null || baseUrl.isEmpty()) {
            return Optional.empty();
        }
        try {
            HttpRequest req = requestBuilder("/users/by-handle/" + urlEncode(userHandle.getBase64Url()))
                    .GET()
                    .build();
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() != 200) {
                return Optional.empty();
            }
            Map<String, Object> body = MAPPER.readValue(resp.body(), new TypeReference<>() {});
            Object u = body.get("username");
            return u instanceof String s && !s.isBlank() ? Optional.of(s) : Optional.empty();
        } catch (Exception e) {
            log.error("REST getUsernameForUserHandle failed.", e);
            return Optional.empty();
        }
    }

    @Override
    public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
        if (credentialId == null) {
            return Optional.empty();
        }
        String query = "/credentials/lookup?credentialId=" + urlEncode(credentialId.getBase64Url());
        if (userHandle != null) {
            query += "&userHandle=" + urlEncode(userHandle.getBase64Url());
        }
        return fetchLookupList(query).stream()
                .findFirst()
                .map(InMemoryWebAuthnCredentialStore::toRegisteredCredential);
    }

    @Override
    public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
        if (credentialId == null) {
            return Collections.emptySet();
        }
        String query = "/credentials/lookup?credentialId=" + urlEncode(credentialId.getBase64Url());
        Set<RegisteredCredential> set = new LinkedHashSet<>();
        for (StoredWebAuthnCredential c : fetchLookupList(query)) {
            set.add(InMemoryWebAuthnCredentialStore.toRegisteredCredential(c));
        }
        return set;
    }

    private List<StoredWebAuthnCredential> fetchLookupList(String pathAndQuery) {
        if (baseUrl.isEmpty()) {
            return Collections.emptyList();
        }
        try {
            HttpRequest req = requestBuilder(pathAndQuery).GET().build();
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() == 404 || resp.statusCode() != 200) {
                return Collections.emptyList();
            }
            String trimmed = resp.body().trim();
            if (trimmed.startsWith("[")) {
                return MAPPER.readValue(trimmed, new TypeReference<>() {});
            }
            return List.of(MAPPER.readValue(trimmed, StoredWebAuthnCredential.class));
        } catch (Exception e) {
            log.error("REST lookup failed.", e);
            return Collections.emptyList();
        }
    }

    private HttpRequest.Builder requestBuilder(String pathAndQuery) {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + pathAndQuery))
                .timeout(timeout);
        if (config.getRestAuthHeaderName() != null && !config.getRestAuthHeaderName().isBlank()
                && config.getRestAuthHeaderValue() != null && !config.getRestAuthHeaderValue().isBlank()) {
            builder.header(config.getRestAuthHeaderName().trim(), config.getRestAuthHeaderValue().trim());
        }
        return builder;
    }

    private static String urlEncode(String val) {
        return URLEncoder.encode(val, StandardCharsets.UTF_8);
    }
}
