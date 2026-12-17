package io.pingfederate.genericwebauthn.store;

import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import com.yubico.webauthn.data.exception.Base64UrlException;
import io.pingfederate.genericwebauthn.model.StoredWebAuthnCredential;

import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;

/**
 * Thread-safe in-memory {@link WebAuthnCredentialStore} for dev, lab, and unit tests.
 */
public class InMemoryWebAuthnCredentialStore implements WebAuthnCredentialStore {

    private final Map<String, List<StoredWebAuthnCredential>> byUsername = new ConcurrentHashMap<>();

    /**
     * Busca todas as credenciais armazenadas em memória para o usuário informado.
     *
     * @param username nome de usuário normalizado.
     * @return lista imutável de credenciais encontradas, ou lista vazia se não houver registros.
     */
    @Override
    public List<StoredWebAuthnCredential> findByUsername(String username) {
        if (username == null || username.isBlank()) {
            return Collections.emptyList();
        }
        return List.copyOf(byUsername.getOrDefault(username, Collections.emptyList()));
    }

    /**
     * Salva ou substitui uma credencial no mapa em memória indexado por usuário.
     *
     * @param credential credencial WebAuthn a ser armazenada.
     */
    @Override
    public void saveCredential(StoredWebAuthnCredential credential) {
        byUsername.compute(credential.getUsername(), (user, existing) -> {
            List<StoredWebAuthnCredential> list = existing != null ? existing : new CopyOnWriteArrayList<>();
            list.removeIf(c -> c.getCredentialIdBase64Url().equals(credential.getCredentialIdBase64Url()));
            list.add(credential);
            return list;
        });
    }

    /**
     * Atualiza o contador de assinaturas e a data do último uso da credencial correspondente em memória.
     *
     * @param username              nome de usuário proprietário da credencial.
     * @param credentialIdBase64Url identificador da credencial em Base64 URL.
     * @param newCount              novo valor do contador de assinaturas.
     * @param usedAt                instante em que a autenticação ocorreu.
     */
    @Override
    public void updateSignatureCount(String username, String credentialIdBase64Url, long newCount, Instant usedAt) {
        byUsername.computeIfPresent(username, (user, list) -> {
            for (int i = 0; i < list.size(); i++) {
                StoredWebAuthnCredential current = list.get(i);
                if (current.getCredentialIdBase64Url().equals(credentialIdBase64Url)) {
                    list.set(i, current.withUpdatedSignatureCount(newCount, usedAt));
                }
            }
            return list;
        });
    }

    /**
     * Remove todas as credenciais em memória associadas ao usuário informado.
     *
     * @param username nome de usuário cujas credenciais serão removidas.
     * @return quantidade de credenciais removidas.
     */
    @Override
    public int deleteCredentialsByUsername(String username) {
        if (username == null || username.isBlank()) {
            return 0;
        }
        List<StoredWebAuthnCredential> removed = byUsername.remove(username);
        return removed == null ? 0 : removed.size();
    }

    /**
     * Retorna o conjunto de descritores de credenciais registradas para o usuário, conforme contrato da biblioteca Yubico.
     *
     * @param username nome de usuário normalizado.
     * @return conjunto de {@link PublicKeyCredentialDescriptor} do usuário.
     */
    @Override
    public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
        return findByUsername(username).stream()
                .map(c -> {
                    try {
                        return PublicKeyCredentialDescriptor.builder()
                                .id(ByteArray.fromBase64Url(c.getCredentialIdBase64Url()))
                                .build();
                    } catch (Base64UrlException e) {
                        throw new IllegalStateException("Invalid stored credentialIdBase64Url", e);
                    }
                })
                .collect(Collectors.toSet());
    }

    /**
     * Obtém o user handle associado ao nome de usuário informado, se existir alguma credencial cadastrada.
     *
     * @param username nome de usuário normalizado.
     * @return {@link Optional} contendo o {@link ByteArray} do user handle, ou vazio se não encontrado.
     */
    @Override
    public Optional<ByteArray> getUserHandleForUsername(String username) {
        return findByUsername(username).stream()
                .findFirst()
                .map(c -> {
                    try {
                        return ByteArray.fromBase64Url(c.getUserHandleBase64Url());
                    } catch (Base64UrlException e) {
                        throw new IllegalStateException("Invalid stored userHandleBase64Url", e);
                    }
                });
    }

    /**
     * Resolve o nome de usuário proprietário de um determinado user handle.
     *
     * @param userHandle identificador opaco do usuário em bytes.
     * @return {@link Optional} com o nome de usuário correspondente, ou vazio se não encontrado.
     */
    @Override
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        String target = userHandle.getBase64Url();
        return byUsername.values().stream()
                .flatMap(List::stream)
                .filter(c -> target.equals(c.getUserHandleBase64Url()))
                .map(StoredWebAuthnCredential::getUsername)
                .findFirst();
    }

    /**
     * Localiza uma credencial registrada específica pelo ID da credencial e pelo user handle opcional.
     *
     * @param credentialId identificador da credencial em bytes.
     * @param userHandle   identificador opaco do usuário em bytes (pode ser nulo).
     * @return {@link Optional} com a {@link RegisteredCredential} encontrada, ou vazio se inexistente.
     */
    @Override
    public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
        String targetCredId = credentialId.getBase64Url();
        String targetHandle = userHandle != null ? userHandle.getBase64Url() : null;
        return byUsername.values().stream()
                .flatMap(List::stream)
                .filter(c -> targetCredId.equals(c.getCredentialIdBase64Url()))
                .filter(c -> targetHandle == null || targetHandle.equals(c.getUserHandleBase64Url()))
                .findFirst()
                .map(InMemoryWebAuthnCredentialStore::toRegisteredCredential);
    }

    /**
     * Localiza todas as credenciais registradas que correspondem ao ID da credencial informado.
     *
     * @param credentialId identificador da credencial em bytes.
     * @return conjunto de {@link RegisteredCredential} correspondentes.
     */
    @Override
    public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
        String targetCredId = credentialId.getBase64Url();
        return byUsername.values().stream()
                .flatMap(List::stream)
                .filter(c -> targetCredId.equals(c.getCredentialIdBase64Url()))
                .map(InMemoryWebAuthnCredentialStore::toRegisteredCredential)
                .collect(Collectors.toSet());
    }

    /**
     * Converte um objeto {@link StoredWebAuthnCredential} para o modelo {@link RegisteredCredential} da biblioteca Yubico.
     *
     * @param cred credencial armazenada a ser convertida.
     * @return instância de {@link RegisteredCredential} decodificada.
     * @throws IllegalStateException se algum campo Base64 URL estiver malformado.
     */
    public static RegisteredCredential toRegisteredCredential(StoredWebAuthnCredential cred) {
        try {
            return RegisteredCredential.builder()
                    .credentialId(ByteArray.fromBase64Url(cred.getCredentialIdBase64Url()))
                    .userHandle(ByteArray.fromBase64Url(cred.getUserHandleBase64Url()))
                    .publicKeyCose(ByteArray.fromBase64Url(cred.getPublicKeyCoseBase64Url()))
                    .signatureCount(cred.getSignatureCount())
                    .build();
        } catch (Base64UrlException e) {
            throw new IllegalStateException("Failed to decode stored FIDO2 credential", e);
        }
    }
}
