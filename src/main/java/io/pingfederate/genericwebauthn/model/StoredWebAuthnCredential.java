package io.pingfederate.genericwebauthn.model;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jdk8.Jdk8Module;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

import java.time.Instant;
import java.util.Objects;

/**
 * Serializable representation of a registered FIDO2/WebAuthn public key credential.
 * Contains only public key metadata (no private key material).
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public final class StoredWebAuthnCredential {

    public static final String STORAGE_PREFIX = "pf-webauthn:v1:";

    private static final ObjectMapper MAPPER = new ObjectMapper()
            .registerModule(new Jdk8Module())
            .registerModule(new JavaTimeModule());

    private final String username;
    private final String credentialIdBase64Url;
    private final String userHandleBase64Url;
    private final String publicKeyCoseBase64Url;
    private final long signatureCount;
    private final String nickname;
    private final Instant createdAt;
    private final Instant lastUsedAt;

    @JsonCreator
    public StoredWebAuthnCredential(
            @JsonProperty("username") String username,
            @JsonProperty("credentialIdBase64Url") String credentialIdBase64Url,
            @JsonProperty("userHandleBase64Url") String userHandleBase64Url,
            @JsonProperty("publicKeyCoseBase64Url") String publicKeyCoseBase64Url,
            @JsonProperty("signatureCount") long signatureCount,
            @JsonProperty("nickname") String nickname,
            @JsonProperty("createdAt") Instant createdAt,
            @JsonProperty("lastUsedAt") Instant lastUsedAt
    ) {
        this.username = Objects.requireNonNull(username, "username must not be null");
        this.credentialIdBase64Url = Objects.requireNonNull(credentialIdBase64Url, "credentialIdBase64Url must not be null");
        this.userHandleBase64Url = Objects.requireNonNull(userHandleBase64Url, "userHandleBase64Url must not be null");
        this.publicKeyCoseBase64Url = Objects.requireNonNull(publicKeyCoseBase64Url, "publicKeyCoseBase64Url must not be null");
        this.signatureCount = signatureCount;
        this.nickname = (nickname == null || nickname.isBlank()) ? "Passkey" : nickname.trim();
        this.createdAt = createdAt != null ? createdAt : Instant.now();
        this.lastUsedAt = lastUsedAt != null ? lastUsedAt : this.createdAt;
    }

    public String getUsername() {
        return username;
    }

    public String getCredentialIdBase64Url() {
        return credentialIdBase64Url;
    }

    public String getUserHandleBase64Url() {
        return userHandleBase64Url;
    }

    public String getPublicKeyCoseBase64Url() {
        return publicKeyCoseBase64Url;
    }

    public long getSignatureCount() {
        return signatureCount;
    }

    public String getNickname() {
        return nickname;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getLastUsedAt() {
        return lastUsedAt;
    }

    public StoredWebAuthnCredential withUpdatedSignatureCount(long newCount, Instant usedAt) {
        return new StoredWebAuthnCredential(
                username,
                credentialIdBase64Url,
                userHandleBase64Url,
                publicKeyCoseBase64Url,
                newCount,
                nickname,
                createdAt,
                usedAt != null ? usedAt : Instant.now()
        );
    }

    public String toJson() {
        try {
            return MAPPER.writeValueAsString(this);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to serialize StoredWebAuthnCredential", e);
        }
    }

    public static StoredWebAuthnCredential fromJson(String json) {
        try {
            return MAPPER.readValue(json, StoredWebAuthnCredential.class);
        } catch (JsonProcessingException e) {
            throw new IllegalArgumentException("Invalid StoredWebAuthnCredential JSON", e);
        }
    }

    public String toStorageValue() {
        return STORAGE_PREFIX + toJson();
    }

    public static StoredWebAuthnCredential fromStorageValue(String rawValue) {
        if (rawValue == null || !rawValue.startsWith(STORAGE_PREFIX)) {
            return null;
        }
        return fromJson(rawValue.substring(STORAGE_PREFIX.length()));
    }
}
