package io.pingfederate.genericwebauthn.store;

import com.yubico.webauthn.CredentialRepository;
import io.pingfederate.genericwebauthn.model.StoredWebAuthnCredential;

import java.time.Instant;
import java.util.List;

/**
 * Pluggable credential repository contract extending Yubico's {@link CredentialRepository}.
 * Implementations can persist FIDO2 public key credentials in Memory, LDAP, JDBC, or REST APIs.
 */
public interface WebAuthnCredentialStore extends CredentialRepository {

    List<StoredWebAuthnCredential> findByUsername(String username);

    void saveCredential(StoredWebAuthnCredential credential);

    void updateSignatureCount(String username, String credentialIdBase64Url, long newCount, Instant usedAt);

    int deleteCredentialsByUsername(String username);
}
