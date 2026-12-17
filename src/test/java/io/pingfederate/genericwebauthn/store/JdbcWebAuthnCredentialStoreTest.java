package io.pingfederate.genericwebauthn.store;

import com.yubico.webauthn.data.ByteArray;
import io.pingfederate.genericwebauthn.config.GenericWebAuthnConfig;
import io.pingfederate.genericwebauthn.config.GenericWebAuthnConfig.StorageBackend;
import io.pingfederate.genericwebauthn.model.StoredWebAuthnCredential;
import org.junit.jupiter.api.Test;

import java.sql.DriverManager;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class JdbcWebAuthnCredentialStoreTest {

    /**
     * Verifica se o repositório JDBC cria a tabela automaticamente e executa todo o ciclo CRUD de credenciais em banco H2.
     *
     * @throws Exception se ocorrer erro de conexão ou execução SQL no banco em memória.
     */
    @Test
    void jdbcStoreAutoCreatesTableAndPersistsCredentials() throws Exception {
        String jdbcUrl = "jdbc:h2:mem:gwa_test_" + System.nanoTime() + ";DB_CLOSE_DELAY=-1";
        GenericWebAuthnConfig cfg = GenericWebAuthnConfig.builder()
                .storageBackend(StorageBackend.JDBC)
                .jdbcTableName("pf_webauthn_credentials")
                .jdbcAutoCreateTable(true)
                .build();

        JdbcWebAuthnCredentialStore store = new JdbcWebAuthnCredentialStore(
                cfg,
                () -> DriverManager.getConnection(jdbcUrl, "sa", "")
        );

        String credId = new ByteArray(new byte[]{10, 20, 30, 40}).getBase64Url();
        String handle = new ByteArray(new byte[]{11, 22, 33, 44}).getBase64Url();
        String cose = new ByteArray(new byte[]{99, 88, 77, 66}).getBase64Url();

        StoredWebAuthnCredential cred = new StoredWebAuthnCredential(
                "bob", credId, handle, cose, 0L, "MacBook", Instant.now(), Instant.now()
        );

        store.saveCredential(cred);

        List<StoredWebAuthnCredential> found = store.findByUsername("bob");
        assertEquals(1, found.size());
        assertEquals("bob", found.get(0).getUsername());
        assertEquals("MacBook", found.get(0).getNickname());

        assertEquals("bob", store.getUsernameForUserHandle(ByteArray.fromBase64Url(handle)).orElse(null));
        assertTrue(store.lookup(ByteArray.fromBase64Url(credId), ByteArray.fromBase64Url(handle)).isPresent());

        store.updateSignatureCount("bob", credId, 7L, Instant.now());
        assertEquals(7L, store.findByUsername("bob").get(0).getSignatureCount());

        int deleted = store.deleteCredentialsByUsername("bob");
        assertEquals(1, deleted);
        assertTrue(store.findByUsername("bob").isEmpty());
    }
}
