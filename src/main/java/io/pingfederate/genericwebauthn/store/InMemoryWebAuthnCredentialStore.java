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

    @Override
    public List<StoredWebAuthnCredential> findByUsername(String username) {
        if (username == null || username.isBlank()) {
            return Collections.emptyList();
        }
        return List.copyOf(byUsername.getOrDefault(username, Collections.emptyList()));
    }

    @Override
    public void saveCredential(StoredWebAuthnCredential credential) {
        byUsername.compute(credential.getUsername(), (user, existing) -> {
            List<StoredWebAuthnCredential> list = existing != null ? existing : new CopyOnWriteArrayList<>();
            list.removeIf(c -> c.getCredentialIdBase64Url().equals(credential.getCredentialIdBase64Url()));
            list.add(credential);
            return list;
        });
    }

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

    @Override
    public int deleteCredentialsByUsername(String username) {
        if (username == null || username.isBlank()) {
            return 0;
        }
        List<StoredWebAuthnCredential> removed = byUsername.remove(username);
        return removed == null ? 0 : removed.size();
    }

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

    @Override
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        String target = userHandle.getBase64Url();
        return byUsername.values().stream()
                .flatMap(List::stream)
                .filter(c -> target.equals(c.getUserHandleBase64Url()))
                .map(StoredWebAuthnCredential::getUsername)
                .findFirst();
    }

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

    @Override
    public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
        String targetCredId = credentialId.getBase64Url();
        return byUsername.values().stream()
                .flatMap(List::stream)
                .filter(c -> targetCredId.equals(c.getCredentialIdBase64Url()))
                .map(InMemoryWebAuthnCredentialStore::toRegisteredCredential)
                .collect(Collectors.toSet());
    }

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
