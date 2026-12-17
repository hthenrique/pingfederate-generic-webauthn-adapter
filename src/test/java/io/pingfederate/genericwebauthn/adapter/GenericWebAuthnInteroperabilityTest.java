package io.pingfederate.genericwebauthn.adapter;

import com.pingidentity.sdk.AuthnAdapterResponse;
import com.pingidentity.sdk.AuthnAdapterResponse.AUTHN_STATUS;
import com.pingidentity.sdk.IdpAuthenticationAdapterV2;
import com.yubico.webauthn.data.ByteArray;
import io.pingfederate.genericwebauthn.config.GenericWebAuthnConfig;
import io.pingfederate.genericwebauthn.config.GenericWebAuthnConfig.OperationMode;
import io.pingfederate.genericwebauthn.config.GenericWebAuthnConfig.UsernameNormalization;
import io.pingfederate.genericwebauthn.model.StoredWebAuthnCredential;
import io.pingfederate.genericwebauthn.service.WebAuthnCeremonyService;
import io.pingfederate.genericwebauthn.store.InMemoryWebAuthnCredentialStore;
import org.junit.jupiter.api.Test;
import org.sourceid.util.log.AttributeMap;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

class GenericWebAuthnInteroperabilityTest {

    /**
     * Verifica se a normalização de nomes de usuário funciona corretamente em todas as estratégias configuradas.
     */
    @Test
    void normalizesUsernamesAcrossAllStrategies() {
        GenericWebAuthnConfig stripDomain = GenericWebAuthnConfig.builder()
                .usernameNormalization(UsernameNormalization.STRIP_DOMAIN_PREFIX)
                .build();
        assertEquals("jdoe", stripDomain.normalizeUsername("CORP\\jdoe"));

        GenericWebAuthnConfig stripEmail = GenericWebAuthnConfig.builder()
                .usernameNormalization(UsernameNormalization.STRIP_EMAIL_DOMAIN)
                .build();
        assertEquals("jdoe", stripEmail.normalizeUsername("jdoe@example.com"));

        GenericWebAuthnConfig bothLower = GenericWebAuthnConfig.builder()
                .usernameNormalization(UsernameNormalization.LOWERCASE_AND_STRIP_DOMAIN)
                .build();
        assertEquals("jdoe", bothLower.normalizeUsername("CORP\\JDoe@example.com"));
    }

    /**
     * Verifica se o adaptador extrai corretamente o nome de usuário encadeado de diferentes contratos de adaptadores anteriores.
     */
    @Test
    void extractsChainedUsernameFromAnyUpstreamAdapterContract() {
        List<String> keys = List.of("customId", "mail", "sAMAccountName", "SAML_SUBJECT");

        AttributeMap kerberosAttrs = new AttributeMap();
        kerberosAttrs.put("sAMAccountName", "CORP\\alice");
        assertEquals("CORP\\alice", GenericWebAuthnIdpAdapter.extractChainedUsername(
                Map.of(IdpAuthenticationAdapterV2.IN_PARAMETER_NAME_CHAINED_ATTRIBUTES, kerberosAttrs),
                keys
        ));

        AttributeMap oidcAttrs = new AttributeMap();
        oidcAttrs.put("mail", "alice@example.com");
        oidcAttrs.put("SAML_SUBJECT", "fallback");
        assertEquals("alice@example.com", GenericWebAuthnIdpAdapter.extractChainedUsername(
                Map.of(IdpAuthenticationAdapterV2.IN_PARAMETER_NAME_CHAINED_ATTRIBUTES, oidcAttrs),
                keys
        ));

        assertEquals("direct_user", GenericWebAuthnIdpAdapter.extractChainedUsername(
                Map.of(IdpAuthenticationAdapterV2.IN_PARAMETER_NAME_USERID, "direct_user"),
                keys
        ));
    }

    /**
     * Verifica se o modo {@code MFA_REQUIRED} falha de forma segura (fail-closed) quando não há usuário encadeado.
     *
     * @throws Exception se ocorrer erro inesperado na invocação do adaptador.
     */
    @Test
    void mfaRequiredFailsClosedWithoutChainedUser() throws Exception {
        GenericWebAuthnConfig cfg = GenericWebAuthnConfig.builder()
                .operationMode(OperationMode.MFA_REQUIRED)
                .build();
        InMemoryWebAuthnCredentialStore store = new InMemoryWebAuthnCredentialStore();
        GenericWebAuthnIdpAdapter adapter = new GenericWebAuthnIdpAdapter(cfg, new WebAuthnCeremonyService(cfg, store));

        AuthnAdapterResponse resp = adapter.lookupAuthN(
                mock(HttpServletRequest.class),
                mock(HttpServletResponse.class),
                Map.of(IdpAuthenticationAdapterV2.IN_PARAMETER_NAME_RESUME_PATH, "/as/resume")
        );

        assertEquals(AUTHN_STATUS.FAILURE, resp.getAuthnStatus());
        assertNotNull(resp.getErrorMessage());
    }

    /**
     * Verifica o ciclo completo (salvar, buscar, atualizar contador e remover) no repositório em memória.
     *
     * @throws Exception se ocorrer erro ao decodificar identificadores Base64 URL.
     */
    @Test
    void inMemoryStoreSupportsFullCredentialLifecycle() throws Exception {
        InMemoryWebAuthnCredentialStore store = new InMemoryWebAuthnCredentialStore();
        String credId = new ByteArray(new byte[]{1, 2, 3, 4}).getBase64Url();
        String handle = new ByteArray(new byte[]{9, 8, 7, 6}).getBase64Url();
        String cose = new ByteArray(new byte[]{5, 5, 5, 5}).getBase64Url();

        StoredWebAuthnCredential cred = new StoredWebAuthnCredential(
                "alice", credId, handle, cose, 1L, "YubiKey", Instant.now(), Instant.now()
        );
        store.saveCredential(cred);

        assertEquals(1, store.findByUsername("alice").size());
        assertEquals("alice", store.getUsernameForUserHandle(ByteArray.fromBase64Url(handle)).orElse(null));
        assertTrue(store.lookup(ByteArray.fromBase64Url(credId), ByteArray.fromBase64Url(handle)).isPresent());

        store.updateSignatureCount("alice", credId, 42L, Instant.now());
        assertEquals(42L, store.findByUsername("alice").get(0).getSignatureCount());

        assertEquals(1, store.deleteCredentialsByUsername("alice"));
        assertTrue(store.findByUsername("alice").isEmpty());
    }
}
