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

    /**
     * Busca todas as credenciais WebAuthn registradas para um determinado nome de usuário.
     *
     * @param username nome de usuário normalizado.
     * @return lista de credenciais encontradas para o usuário.
     */
    List<StoredWebAuthnCredential> findByUsername(String username);

    /**
     * Persiste uma nova credencial WebAuthn ou atualiza uma existente.
     *
     * @param credential objeto {@link StoredWebAuthnCredential} a ser armazenado.
     */
    void saveCredential(StoredWebAuthnCredential credential);

    /**
     * Atualiza o contador de assinaturas e o instante do último uso de uma credencial após autenticação bem-sucedida.
     *
     * @param username              nome de usuário proprietário da credencial.
     * @param credentialIdBase64Url identificador da credencial codificado em Base64 URL.
     * @param newCount              novo valor do contador de assinaturas retornado pelo autenticador.
     * @param usedAt                data/hora em que a credencial foi utilizada.
     */
    void updateSignatureCount(String username, String credentialIdBase64Url, long newCount, Instant usedAt);

    /**
     * Remove todas as credenciais WebAuthn associadas a um nome de usuário.
     *
     * @param username nome de usuário cujas credenciais serão removidas.
     * @return quantidade de credenciais removidas.
     */
    int deleteCredentialsByUsername(String username);
}
