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

    /**
     * Constrói uma nova instância de credencial WebAuthn armazenada.
     *
     * @param username               nome de usuário normalizado proprietário da credencial.
     * @param credentialIdBase64Url  identificador único da credencial codificado em Base64 URL.
     * @param userHandleBase64Url    identificador opaco do usuário (user handle) codificado em Base64 URL.
     * @param publicKeyCoseBase64Url chave pública no formato COSE codificada em Base64 URL.
     * @param signatureCount         contador de assinaturas retornado pelo autenticador para detecção de clonagem.
     * @param nickname               apelido amigável atribuído à credencial (padrão {@code "Passkey"} se vazio).
     * @param createdAt              instante de criação da credencial (usa o instante atual se nulo).
     * @param lastUsedAt             instante da última utilização da credencial (usa {@code createdAt} se nulo).
     */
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

    /**
     * Retorna o nome de usuário associado a esta credencial.
     *
     * @return nome de usuário normalizado.
     */
    public String getUsername() {
        return username;
    }

    /**
     * Retorna o identificador da credencial em Base64 URL.
     *
     * @return ID da credencial codificado em Base64 URL.
     */
    public String getCredentialIdBase64Url() {
        return credentialIdBase64Url;
    }

    /**
     * Retorna o identificador opaco do usuário (user handle) em Base64 URL.
     *
     * @return user handle codificado em Base64 URL.
     */
    public String getUserHandleBase64Url() {
        return userHandleBase64Url;
    }

    /**
     * Retorna a chave pública COSE codificada em Base64 URL.
     *
     * @return chave pública COSE em Base64 URL.
     */
    public String getPublicKeyCoseBase64Url() {
        return publicKeyCoseBase64Url;
    }

    /**
     * Retorna o contador atual de assinaturas da credencial.
     *
     * @return valor do contador de assinaturas.
     */
    public long getSignatureCount() {
        return signatureCount;
    }

    /**
     * Retorna o apelido amigável da credencial.
     *
     * @return apelido da credencial.
     */
    public String getNickname() {
        return nickname;
    }

    /**
     * Retorna o instante de criação da credencial.
     *
     * @return data/hora de criação.
     */
    public Instant getCreatedAt() {
        return createdAt;
    }

    /**
     * Retorna o instante do último uso registrado para a credencial.
     *
     * @return data/hora da última utilização.
     */
    public Instant getLastUsedAt() {
        return lastUsedAt;
    }

    /**
     * Cria uma nova cópia imutável desta credencial com o contador de assinaturas e data de uso atualizados.
     *
     * @param newCount novo valor do contador de assinaturas.
     * @param usedAt   instante em que a credencial foi utilizada (usa o instante atual se nulo).
     * @return nova instância de {@link StoredWebAuthnCredential} atualizada.
     */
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

    /**
     * Serializa esta credencial para uma string JSON.
     *
     * @return representação JSON da credencial.
     * @throws IllegalStateException se ocorrer erro durante a serialização JSON.
     */
    public String toJson() {
        try {
            return MAPPER.writeValueAsString(this);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to serialize StoredWebAuthnCredential", e);
        }
    }

    /**
     * Desserializa uma credencial a partir de uma string JSON.
     *
     * @param json string contendo a representação JSON da credencial.
     * @return instância de {@link StoredWebAuthnCredential} reconstruída.
     * @throws IllegalArgumentException se o JSON for inválido.
     */
    public static StoredWebAuthnCredential fromJson(String json) {
        try {
            return MAPPER.readValue(json, StoredWebAuthnCredential.class);
        } catch (JsonProcessingException e) {
            throw new IllegalArgumentException("Invalid StoredWebAuthnCredential JSON", e);
        }
    }

    /**
     * Converte esta credencial para o formato textual prefixado usado em armazenamento (ex.: atributo LDAP).
     *
     * @return string prefixada com {@link #STORAGE_PREFIX} seguida do JSON da credencial.
     */
    public String toStorageValue() {
        return STORAGE_PREFIX + toJson();
    }

    /**
     * Reconstrói uma credencial a partir do valor armazenado prefixado, se válido.
     *
     * @param rawValue valor bruto recuperado do armazenamento.
     * @return instância de {@link StoredWebAuthnCredential}, ou {@code null} caso o valor não possua o prefixo esperado.
     */
    public static StoredWebAuthnCredential fromStorageValue(String rawValue) {
        if (rawValue == null || !rawValue.startsWith(STORAGE_PREFIX)) {
            return null;
        }
        return fromJson(rawValue.substring(STORAGE_PREFIX.length()));
    }
}
