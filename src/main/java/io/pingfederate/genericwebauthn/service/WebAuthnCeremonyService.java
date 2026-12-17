package io.pingfederate.genericwebauthn.service;

import com.yubico.webauthn.AssertionRequest;
import com.yubico.webauthn.AssertionResult;
import com.yubico.webauthn.FinishAssertionOptions;
import com.yubico.webauthn.FinishRegistrationOptions;
import com.yubico.webauthn.RegistrationResult;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartAssertionOptions;
import com.yubico.webauthn.StartRegistrationOptions;
import com.yubico.webauthn.data.AuthenticatorAssertionResponse;
import com.yubico.webauthn.data.AuthenticatorAttestationResponse;
import com.yubico.webauthn.data.AuthenticatorSelectionCriteria;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.ClientAssertionExtensionOutputs;
import com.yubico.webauthn.data.ClientRegistrationExtensionOutputs;
import com.yubico.webauthn.data.PublicKeyCredential;
import com.yubico.webauthn.data.PublicKeyCredentialCreationOptions;
import com.yubico.webauthn.data.RelyingPartyIdentity;
import com.yubico.webauthn.data.UserIdentity;
import com.yubico.webauthn.exception.AssertionFailedException;
import com.yubico.webauthn.exception.RegistrationFailedException;
import io.pingfederate.genericwebauthn.config.GenericWebAuthnConfig;
import io.pingfederate.genericwebauthn.model.StoredWebAuthnCredential;
import io.pingfederate.genericwebauthn.security.SecurityUtils;
import io.pingfederate.genericwebauthn.store.WebAuthnCredentialStore;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Local FIDO2/WebAuthn ceremony engine backed by Yubico webauthn-server-core.
 */
public class WebAuthnCeremonyService {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final GenericWebAuthnConfig config;
    private final WebAuthnCredentialStore store;
    private final RelyingParty relyingParty;

    /**
     * Inicializa o serviço de cerimônias WebAuthn configurando a Relying Party com o repositório de credenciais.
     *
     * @param config configuração imutável do adaptador WebAuthn.
     * @param store  repositório utilizado para consultar e persistir credenciais.
     */
    public WebAuthnCeremonyService(GenericWebAuthnConfig config, WebAuthnCredentialStore store) {
        this.config = config;
        this.store = store;
        RelyingPartyIdentity rpIdentity = RelyingPartyIdentity.builder()
                .id(config.getRpId())
                .name(config.getRpName())
                .build();
        this.relyingParty = RelyingParty.builder()
                .identity(rpIdentity)
                .credentialRepository(store)
                .origins(config.getAllowedOrigins())
                .build();
    }

    /**
     * Lista todas as credenciais WebAuthn registradas para o usuário informado.
     *
     * @param username nome de usuário normalizado.
     * @return lista de credenciais armazenadas do usuário.
     */
    public List<StoredWebAuthnCredential> getCredentialsForUser(String username) {
        return store.findByUsername(username);
    }

    /**
     * Remove todas as credenciais WebAuthn associadas ao usuário informado.
     *
     * @param username nome de usuário normalizado.
     * @return número de credenciais removidas.
     */
    public int deleteCredentialsForUser(String username) {
        return store.deleteCredentialsByUsername(username);
    }

    /**
     * Inicia uma cerimônia de registro WebAuthn gerando o desafio e as opções de criação de credencial.
     *
     * @param username    nome de usuário normalizado que está registrando a passkey.
     * @param displayName nome de exibição do usuário apresentado pelo autenticador.
     * @return objeto {@link RegistrationChallenge} contendo o JSON da requisição no servidor e as opções para o cliente.
     * @throws IllegalStateException se falhar a serialização das opções de registro.
     */
    public RegistrationChallenge startRegistration(String username, String displayName) {
        ByteArray userHandle = store.getUserHandleForUsername(username)
                .orElseGet(() -> {
                    byte[] bytes = new byte[32];
                    RANDOM.nextBytes(bytes);
                    return new ByteArray(bytes);
                });

        UserIdentity userIdentity = UserIdentity.builder()
                .name(username)
                .displayName((displayName == null || displayName.isBlank()) ? username : displayName)
                .id(userHandle)
                .build();

        AuthenticatorSelectionCriteria selection = AuthenticatorSelectionCriteria.builder()
                .userVerification(config.getUserVerification())
                .residentKey(config.getResidentKey())
                .build();

        PublicKeyCredentialCreationOptions options = relyingParty.startRegistration(
                StartRegistrationOptions.builder()
                        .user(userIdentity)
                        .authenticatorSelection(selection)
                        .timeout(120_000L)
                        .build()
        );

        try {
            return new RegistrationChallenge(options.toJson(), options.toCredentialsCreateJson());
        } catch (Exception e) {
            throw new IllegalStateException("Failed to serialize WebAuthn registration options", e);
        }
    }

    /**
     * Valida e conclui a cerimônia de registro WebAuthn, persistindo a nova credencial no repositório.
     *
     * @param username               nome de usuário normalizado proprietário da credencial.
     * @param requestJson            JSON da requisição de criação originalmente gerada pelo servidor.
     * @param credentialResponseJson JSON de resposta retornado por {@code navigator.credentials.create()}.
     * @param nickname               apelido amigável escolhido para identificar a credencial.
     * @return credencial {@link StoredWebAuthnCredential} validada e persistida.
     * @throws IllegalArgumentException se a validação criptográfica falhar ou o payload for inválido.
     */
    public StoredWebAuthnCredential finishRegistration(
            String username,
            String requestJson,
            String credentialResponseJson,
            String nickname
    ) {
        try {
            PublicKeyCredentialCreationOptions request = PublicKeyCredentialCreationOptions.fromJson(requestJson);
            PublicKeyCredential<AuthenticatorAttestationResponse, ClientRegistrationExtensionOutputs> pkc =
                    PublicKeyCredential.parseRegistrationResponseJson(credentialResponseJson);

            RegistrationResult result = relyingParty.finishRegistration(
                    FinishRegistrationOptions.builder()
                            .request(request)
                            .response(pkc)
                            .build()
            );

            Instant now = Instant.now();
            StoredWebAuthnCredential stored = new StoredWebAuthnCredential(
                    username,
                    result.getKeyId().getId().getBase64Url(),
                    request.getUser().getId().getBase64Url(),
                    result.getPublicKeyCose().getBase64Url(),
                    result.getSignatureCount(),
                    SecurityUtils.sanitizeNickname(nickname),
                    now,
                    now
            );
            store.saveCredential(stored);
            return stored;
        } catch (RegistrationFailedException e) {
            throw new IllegalArgumentException("WebAuthn registration validation failed: " + e.getMessage(), e);
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid WebAuthn registration payload.", e);
        }
    }

    /**
     * Inicia uma cerimônia de autenticação (assertion) WebAuthn gerando o desafio para o navegador.
     *
     * @param usernameOpt nome de usuário opcional (vazio para fluxo discoverable/passwordless).
     * @return objeto {@link AssertionChallenge} com o JSON da requisição do servidor e as opções do cliente.
     * @throws IllegalStateException se falhar a serialização das opções de asserção.
     */
    public AssertionChallenge startAssertion(Optional<String> usernameOpt) {
        StartAssertionOptions.StartAssertionOptionsBuilder builder = StartAssertionOptions.builder()
                .userVerification(config.getUserVerification())
                .timeout(120_000L);
        usernameOpt.filter(u -> !u.isBlank()).ifPresent(builder::username);

        AssertionRequest request = relyingParty.startAssertion(builder.build());
        try {
            return new AssertionChallenge(request.toJson(), request.toCredentialsGetJson());
        } catch (Exception e) {
            throw new IllegalStateException("Failed to serialize WebAuthn assertion options", e);
        }
    }

    /**
     * Valida a asserção WebAuthn retornada pelo autenticador e atualiza o contador de assinaturas da credencial.
     *
     * @param requestJson            JSON do desafio de asserção originalmente gerado pelo servidor.
     * @param credentialResponseJson JSON da resposta retornada por {@code navigator.credentials.get()}.
     * @return resultado {@link VerifiedAuthnResult} contendo usuário, ID da credencial, flag de verificação e contador.
     * @throws IllegalArgumentException se a verificação da assinatura falhar ou o payload for inválido.
     */
    public VerifiedAuthnResult finishAssertion(String requestJson, String credentialResponseJson) {
        try {
            AssertionRequest request = AssertionRequest.fromJson(requestJson);
            PublicKeyCredential<AuthenticatorAssertionResponse, ClientAssertionExtensionOutputs> pkc =
                    PublicKeyCredential.parseAssertionResponseJson(credentialResponseJson);

            AssertionResult result = relyingParty.finishAssertion(
                    FinishAssertionOptions.builder()
                            .request(request)
                            .response(pkc)
                            .build()
            );
            if (!result.isSuccess()) {
                throw new IllegalArgumentException("WebAuthn assertion verification returned false.");
            }

            String username = result.getUsername();
            String credentialId = result.getCredential().getCredentialId().getBase64Url();
            store.updateSignatureCount(username, credentialId, result.getSignatureCount(), Instant.now());

            return new VerifiedAuthnResult(
                    username,
                    credentialId,
                    result.isUserVerified(),
                    result.getSignatureCount()
            );
        } catch (AssertionFailedException e) {
            throw new IllegalArgumentException("WebAuthn authentication failed: " + e.getMessage(), e);
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid WebAuthn authentication payload.", e);
        }
    }

    public record RegistrationChallenge(String serverRequestJson, String clientOptionsJson) {}

    public record AssertionChallenge(String serverRequestJson, String clientOptionsJson) {}

    public record VerifiedAuthnResult(
            String username,
            String credentialIdBase64Url,
            boolean userVerified,
            long signatureCount
    ) {}
}
