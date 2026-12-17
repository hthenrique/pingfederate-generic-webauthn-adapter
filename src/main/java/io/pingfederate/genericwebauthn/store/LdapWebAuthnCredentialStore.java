package io.pingfederate.genericwebauthn.store;

import com.pingidentity.access.DataSourceAccessor;
import com.pingidentity.access.TrustedCAAccessor;
import com.unboundid.ldap.sdk.Filter;
import com.unboundid.ldap.sdk.LDAPConnection;
import com.unboundid.ldap.sdk.LDAPConnectionOptions;
import com.unboundid.ldap.sdk.Modification;
import com.unboundid.ldap.sdk.ModificationType;
import com.unboundid.ldap.sdk.ModifyRequest;
import com.unboundid.ldap.sdk.SearchRequest;
import com.unboundid.ldap.sdk.SearchResult;
import com.unboundid.ldap.sdk.SearchResultEntry;
import com.unboundid.ldap.sdk.SearchScope;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import com.yubico.webauthn.data.PublicKeyCredentialType;
import com.yubico.webauthn.data.exception.Base64UrlException;
import io.pingfederate.genericwebauthn.config.GenericWebAuthnConfig;
import io.pingfederate.genericwebauthn.model.StoredWebAuthnCredential;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.sourceid.saml20.domain.datasource.info.LdapInfo;

import javax.net.SocketFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.net.URI;
import java.security.KeyStore;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * LDAP-backed {@link WebAuthnCredentialStore} using PingFederate's configured LDAP Data Store.
 * Uses parameterized UnboundID filters to prevent LDAP injection.
 * Record format: pf-webauthn:v1:&lt;userHandleBase64Url&gt;:&lt;credentialIdBase64Url&gt;:&lt;json&gt;
 */
public class LdapWebAuthnCredentialStore implements WebAuthnCredentialStore {

    private static final Log log = LogFactory.getLog(LdapWebAuthnCredentialStore.class);
    static final String RECORD_PREFIX = "pf-webauthn:v1:";

    private final GenericWebAuthnConfig config;

    /**
     * Inicializa o repositório LDAP com a configuração do adaptador.
     *
     * @param config configuração contendo o ID do datastore LDAP, Base DN e nomes de atributos.
     */
    public LdapWebAuthnCredentialStore(GenericWebAuthnConfig config) {
        this.config = config;
    }

    /**
     * Busca no diretório LDAP todas as credenciais WebAuthn armazenadas para o usuário informado.
     *
     * @param username nome de usuário normalizado.
     * @return lista de credenciais encontradas no atributo configurado do usuário.
     * @throws IllegalStateException se ocorrer erro de comunicação ou leitura no LDAP.
     */
    @Override
    public List<StoredWebAuthnCredential> findByUsername(String username) {
        if (username == null || username.isBlank()) {
            return Collections.emptyList();
        }
        try (LDAPConnection conn = openConnection()) {
            Optional<SearchResultEntry> entryOpt = findUserEntryByUsername(conn, username);
            return entryOpt.map(this::parseCredentialsFromEntry).orElse(Collections.emptyList());
        } catch (Exception e) {
            log.error("Failed to load WebAuthn credentials from LDAP.", e);
            throw new IllegalStateException("LDAP read failed.", e);
        }
    }

    /**
     * Salva ou substitui uma credencial WebAuthn no atributo LDAP configurado para o usuário.
     *
     * @param credential credencial {@link StoredWebAuthnCredential} a ser persistida.
     * @throws IllegalStateException se o usuário não for encontrado ou falhar a escrita no LDAP.
     */
    @Override
    public void saveCredential(StoredWebAuthnCredential credential) {
        try (LDAPConnection conn = openConnection()) {
            SearchResultEntry entry = findUserEntryByUsername(conn, credential.getUsername())
                    .orElseThrow(() -> new IllegalStateException("User not found in LDAP: " + credential.getUsername()));

            List<String> updatedValues = retainNonMatchingCredentials(entry, credential.getCredentialIdBase64Url());
            updatedValues.add(encodeRecord(credential));

            Modification mod = new Modification(
                    ModificationType.REPLACE,
                    config.getLdapCredentialAttribute(),
                    updatedValues.toArray(String[]::new)
            );
            conn.modify(new ModifyRequest(entry.getDN(), mod));
        } catch (Exception e) {
            log.error("Failed to save WebAuthn credential to LDAP.", e);
            throw new IllegalStateException("LDAP write failed.", e);
        }
    }

    /**
     * Atualiza o contador de assinaturas e o timestamp de último uso de uma credencial no LDAP.
     *
     * @param username              nome de usuário proprietário da credencial.
     * @param credentialIdBase64Url identificador da credencial em Base64 URL.
     * @param newCount              novo valor do contador de assinaturas.
     * @param usedAt                instante da utilização da credencial.
     * @throws IllegalStateException se ocorrer erro ao modificar a entrada no LDAP.
     */
    @Override
    public void updateSignatureCount(String username, String credentialIdBase64Url, long newCount, Instant usedAt) {
        try (LDAPConnection conn = openConnection()) {
            Optional<SearchResultEntry> entryOpt = findUserEntryByUsername(conn, username);
            if (entryOpt.isEmpty()) {
                return;
            }
            SearchResultEntry entry = entryOpt.get();
            List<StoredWebAuthnCredential> existing = parseCredentialsFromEntry(entry);
            Optional<StoredWebAuthnCredential> target = existing.stream()
                    .filter(c -> c.getCredentialIdBase64Url().equals(credentialIdBase64Url))
                    .findFirst();
            if (target.isEmpty()) {
                return;
            }

            List<String> updatedValues = retainNonMatchingCredentials(entry, credentialIdBase64Url);
            updatedValues.add(encodeRecord(target.get().withUpdatedSignatureCount(newCount, usedAt)));

            Modification mod = new Modification(
                    ModificationType.REPLACE,
                    config.getLdapCredentialAttribute(),
                    updatedValues.toArray(String[]::new)
            );
            conn.modify(new ModifyRequest(entry.getDN(), mod));
        } catch (Exception e) {
            log.error("Failed to update signature count in LDAP.", e);
            throw new IllegalStateException("LDAP signature count update failed.", e);
        }
    }

    /**
     * Remove todas as credenciais WebAuthn do atributo LDAP do usuário, preservando valores não-WebAuthn.
     *
     * @param username nome de usuário cujas credenciais serão removidas.
     * @return quantidade de credenciais WebAuthn removidas.
     * @throws IllegalStateException se ocorrer erro durante a modificação no LDAP.
     */
    @Override
    public int deleteCredentialsByUsername(String username) {
        if (username == null || username.isBlank()) {
            return 0;
        }
        try (LDAPConnection conn = openConnection()) {
            Optional<SearchResultEntry> entryOpt = findUserEntryByUsername(conn, username);
            if (entryOpt.isEmpty()) {
                return 0;
            }
            SearchResultEntry entry = entryOpt.get();
            String[] rawValues = entry.getAttributeValues(config.getLdapCredentialAttribute());
            if (rawValues == null || rawValues.length == 0) {
                return 0;
            }
            List<String> remaining = new ArrayList<>();
            int removedCount = 0;
            for (String val : rawValues) {
                if (val != null && val.startsWith(RECORD_PREFIX)) {
                    removedCount++;
                } else if (val != null) {
                    remaining.add(val);
                }
            }
            if (removedCount > 0) {
                Modification mod = remaining.isEmpty()
                        ? new Modification(ModificationType.DELETE, config.getLdapCredentialAttribute())
                        : new Modification(ModificationType.REPLACE, config.getLdapCredentialAttribute(), remaining.toArray(String[]::new));
                conn.modify(new ModifyRequest(entry.getDN(), mod));
            }
            return removedCount;
        } catch (Exception e) {
            log.error("Failed to delete WebAuthn credentials in LDAP.", e);
            throw new IllegalStateException("LDAP delete failed.", e);
        }
    }

    /**
     * Retorna os descritores de credenciais públicas associadas ao usuário no diretório LDAP.
     *
     * @param username nome de usuário normalizado.
     * @return conjunto de {@link PublicKeyCredentialDescriptor} do usuário.
     */
    @Override
    public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
        Set<PublicKeyCredentialDescriptor> descriptors = new LinkedHashSet<>();
        for (StoredWebAuthnCredential cred : findByUsername(username)) {
            try {
                descriptors.add(PublicKeyCredentialDescriptor.builder()
                        .id(ByteArray.fromBase64Url(cred.getCredentialIdBase64Url()))
                        .type(PublicKeyCredentialType.PUBLIC_KEY)
                        .build());
            } catch (Base64UrlException e) {
                log.warn("Ignoring malformed credentialId in LDAP for user " + username, e);
            }
        }
        return descriptors;
    }

    /**
     * Obtém o user handle do usuário a partir da primeira credencial WebAuthn encontrada no LDAP.
     *
     * @param username nome de usuário normalizado.
     * @return {@link Optional} contendo o {@link ByteArray} do user handle, ou vazio se inexistente.
     */
    @Override
    public Optional<ByteArray> getUserHandleForUsername(String username) {
        return findByUsername(username).stream()
                .findFirst()
                .map(c -> {
                    try {
                        return ByteArray.fromBase64Url(c.getUserHandleBase64Url());
                    } catch (Base64UrlException e) {
                        throw new IllegalStateException("Invalid userHandle in LDAP", e);
                    }
                });
    }

    /**
     * Localiza no LDAP o nome de usuário correspondente a um determinado user handle usando filtro de prefixo.
     *
     * @param userHandle identificador opaco do usuário em bytes.
     * @return {@link Optional} com o nome de usuário encontrado (quando único), ou vazio caso contrário.
     */
    @Override
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        if (userHandle == null) {
            return Optional.empty();
        }
        String prefix = RECORD_PREFIX + userHandle.getBase64Url() + ":";
        try (LDAPConnection conn = openConnection()) {
            Filter filter = Filter.createSubInitialFilter(config.getLdapCredentialAttribute(), prefix);
            SearchRequest req = new SearchRequest(
                    config.getBaseDn(),
                    SearchScope.SUB,
                    filter,
                    config.getLdapUsernameAttribute(),
                    config.getLdapCredentialAttribute()
            );
            req.setSizeLimit(2);
            SearchResult result = conn.search(req);
            if (result.getEntryCount() != 1) {
                return Optional.empty();
            }
            return Optional.ofNullable(result.getSearchEntries().get(0).getAttributeValue(config.getLdapUsernameAttribute()));
        } catch (Exception e) {
            log.error("Failed to lookup username by userHandle in LDAP.", e);
            return Optional.empty();
        }
    }

    /**
     * Busca no LDAP uma credencial registrada pelo ID da credencial e pelo user handle opcional.
     *
     * @param credentialId identificador da credencial em bytes.
     * @param userHandle   identificador opaco do usuário em bytes (pode ser nulo).
     * @return {@link Optional} com a {@link RegisteredCredential} encontrada, ou vazio se não encontrada.
     */
    @Override
    public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
        if (credentialId == null) {
            return Optional.empty();
        }
        String credIdB64 = credentialId.getBase64Url();
        try (LDAPConnection conn = openConnection()) {
            Filter filter = userHandle != null
                    ? Filter.createSubInitialFilter(config.getLdapCredentialAttribute(), RECORD_PREFIX + userHandle.getBase64Url() + ":" + credIdB64 + ":")
                    : Filter.createSubAnyFilter(config.getLdapCredentialAttribute(), ":" + credIdB64 + ":");
            SearchRequest req = new SearchRequest(
                    config.getBaseDn(),
                    SearchScope.SUB,
                    filter,
                    config.getLdapCredentialAttribute()
            );
            req.setSizeLimit(2);
            SearchResult result = conn.search(req);
            for (SearchResultEntry entry : result.getSearchEntries()) {
                for (StoredWebAuthnCredential cred : parseCredentialsFromEntry(entry)) {
                    if (cred.getCredentialIdBase64Url().equals(credIdB64)
                            && (userHandle == null || cred.getUserHandleBase64Url().equals(userHandle.getBase64Url()))) {
                        return Optional.of(InMemoryWebAuthnCredentialStore.toRegisteredCredential(cred));
                    }
                }
            }
            return Optional.empty();
        } catch (Exception e) {
            log.error("Failed to lookup credential in LDAP.", e);
            return Optional.empty();
        }
    }

    /**
     * Busca no LDAP todas as credenciais registradas que correspondem ao ID da credencial informado.
     *
     * @param credentialId identificador da credencial em bytes.
     * @return conjunto de {@link RegisteredCredential} correspondentes.
     */
    @Override
    public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
        if (credentialId == null) {
            return Collections.emptySet();
        }
        String credIdB64 = credentialId.getBase64Url();
        Set<RegisteredCredential> matches = new LinkedHashSet<>();
        try (LDAPConnection conn = openConnection()) {
            Filter filter = Filter.createSubAnyFilter(config.getLdapCredentialAttribute(), ":" + credIdB64 + ":");
            SearchRequest req = new SearchRequest(
                    config.getBaseDn(),
                    SearchScope.SUB,
                    filter,
                    config.getLdapCredentialAttribute()
            );
            SearchResult result = conn.search(req);
            for (SearchResultEntry entry : result.getSearchEntries()) {
                for (StoredWebAuthnCredential cred : parseCredentialsFromEntry(entry)) {
                    if (cred.getCredentialIdBase64Url().equals(credIdB64)) {
                        matches.add(InMemoryWebAuthnCredentialStore.toRegisteredCredential(cred));
                    }
                }
            }
        } catch (Exception e) {
            log.error("Failed to lookupAll credentials in LDAP.", e);
        }
        return matches;
    }

    /**
     * Localiza a entrada LDAP única correspondente ao nome de usuário configurado.
     *
     * @param conn     conexão LDAP ativa.
     * @param username nome de usuário normalizado a ser buscado.
     * @return {@link Optional} contendo a {@link SearchResultEntry} se exatamente uma entrada for encontrada.
     * @throws Exception se ocorrer erro na busca LDAP.
     */
    private Optional<SearchResultEntry> findUserEntryByUsername(LDAPConnection conn, String username) throws Exception {
        Filter filter = Filter.createEqualityFilter(config.getLdapUsernameAttribute(), username);
        SearchRequest req = new SearchRequest(
                config.getBaseDn(),
                SearchScope.SUB,
                filter,
                config.getLdapUsernameAttribute(),
                config.getLdapCredentialAttribute()
        );
        req.setSizeLimit(2);
        SearchResult result = conn.search(req);
        if (result.getEntryCount() != 1) {
            return Optional.empty();
        }
        return Optional.of(result.getSearchEntries().get(0));
    }

    /**
     * Extrai e decodifica todas as credenciais WebAuthn válidas do atributo LDAP de uma entrada.
     *
     * @param entry entrada LDAP retornada pela busca.
     * @return lista de {@link StoredWebAuthnCredential} decodificadas.
     */
    private List<StoredWebAuthnCredential> parseCredentialsFromEntry(SearchResultEntry entry) {
        String[] rawValues = entry.getAttributeValues(config.getLdapCredentialAttribute());
        if (rawValues == null) {
            return Collections.emptyList();
        }
        List<StoredWebAuthnCredential> list = new ArrayList<>();
        for (String raw : rawValues) {
            decodeRecord(raw).ifPresent(list::add);
        }
        return list;
    }

    /**
     * Mantém todos os valores do atributo LDAP da entrada, exceto a credencial cujo ID será substituído.
     *
     * @param entry                 entrada LDAP do usuário.
     * @param credentialIdToReplace ID da credencial (em Base64 URL) que será removida da lista atual.
     * @return lista de strings preservadas para atualização do atributo LDAP.
     */
    private List<String> retainNonMatchingCredentials(SearchResultEntry entry, String credentialIdToReplace) {
        List<String> retained = new ArrayList<>();
        String[] rawValues = entry.getAttributeValues(config.getLdapCredentialAttribute());
        if (rawValues == null) {
            return retained;
        }
        for (String raw : rawValues) {
            Optional<StoredWebAuthnCredential> decoded = decodeRecord(raw);
            if (decoded.isEmpty() || !decoded.get().getCredentialIdBase64Url().equals(credentialIdToReplace)) {
                retained.add(raw);
            }
        }
        return retained;
    }

    /**
     * Codifica uma credencial no formato textual indexável gravado no LDAP.
     *
     * @param cred credencial a ser codificada.
     * @return registro formatado com prefixo, userHandle, credentialId e JSON.
     */
    static String encodeRecord(StoredWebAuthnCredential cred) {
        return RECORD_PREFIX + cred.getUserHandleBase64Url() + ":" + cred.getCredentialIdBase64Url() + ":" + cred.toJson();
    }

    /**
     * Decodifica um registro textual armazenado no LDAP para {@link StoredWebAuthnCredential}.
     *
     * @param raw valor bruto do atributo LDAP.
     * @return {@link Optional} com a credencial decodificada, ou vazio se o formato não corresponder.
     */
    static Optional<StoredWebAuthnCredential> decodeRecord(String raw) {
        if (raw == null || !raw.startsWith(RECORD_PREFIX)) {
            return Optional.empty();
        }
        String remainder = raw.substring(RECORD_PREFIX.length());
        int firstColon = remainder.indexOf(':');
        if (firstColon <= 0) {
            return Optional.empty();
        }
        int secondColon = remainder.indexOf(':', firstColon + 1);
        if (secondColon <= firstColon + 1) {
            return Optional.empty();
        }
        try {
            return Optional.of(StoredWebAuthnCredential.fromJson(remainder.substring(secondColon + 1)));
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    /**
     * Abre e autentica uma conexão LDAP utilizando as informações do Data Store do PingFederate.
     *
     * @return conexão {@link LDAPConnection} pronta para consultas e modificações.
     * @throws Exception se o datastore não for encontrado ou falhar a conexão/bind.
     */
    private LDAPConnection openConnection() throws Exception {
        LdapInfo ldapInfo = new DataSourceAccessor().getLdapInfo(config.getLdapDatastoreId());
        if (ldapInfo == null) {
            throw new IllegalStateException("LDAP Data Store not found in PingFederate: " + config.getLdapDatastoreId());
        }
        HostAndPort endpoint = parseEndpointStrings(ldapInfo.isUseSSL(), ldapInfo.getHost(), ldapInfo.getServerUrl());
        LDAPConnectionOptions options = new LDAPConnectionOptions();
        options.setConnectTimeoutMillis(ldapInfo.getConnTimeoutMillis() > 0 ? ldapInfo.getConnTimeoutMillis() : 5_000);
        options.setResponseTimeoutMillis(ldapInfo.getReadTimeoutMillis() > 0 ? ldapInfo.getReadTimeoutMillis() : 5_000);
        options.setFollowReferrals(false);

        LDAPConnection connection = endpoint.useSsl()
                ? new LDAPConnection(buildTrustedSslSocketFactory(), options, endpoint.host(), endpoint.port())
                : new LDAPConnection(options, endpoint.host(), endpoint.port());

        String bindDn = ldapInfo.getPrincipal();
        String bindPassword = ldapInfo.getCredentials();
        if (bindDn != null && !bindDn.isBlank() && bindPassword != null) {
            connection.bind(bindDn, bindPassword);
        }
        return connection;
    }

    /**
     * Constrói uma {@link SocketFactory} TLSv1.3 confiando nas autoridades certificadoras configuradas no PingFederate.
     *
     * @return {@link SocketFactory} configurada com o truststore do PingFederate.
     * @throws Exception se ocorrer erro ao carregar certificados ou inicializar o contexto SSL.
     */
    private SocketFactory buildTrustedSslSocketFactory() throws Exception {
        KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
        trustStore.load(null, null);
        Set<TrustAnchor> anchors = new TrustedCAAccessor().getAllTrustAnchors();
        int idx = 0;
        if (anchors != null) {
            for (TrustAnchor anchor : anchors) {
                X509Certificate cert = anchor.getTrustedCert();
                if (cert != null) {
                    trustStore.setCertificateEntry("pf-ca-" + (idx++), cert);
                }
            }
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustStore);
        SSLContext sslContext = SSLContext.getInstance("TLSv1.3");
        sslContext.init(null, tmf.getTrustManagers(), null);
        return sslContext.getSocketFactory();
    }

    /**
     * Analisa as strings de host ou URL do servidor LDAP do PingFederate para extrair host, porta e uso de SSL.
     *
     * @param ssl       indica se SSL está habilitado na configuração do datastore.
     * @param rawHost   valor bruto do campo host do datastore.
     * @param serverUrl URL completa do servidor LDAP (usada como alternativa se {@code rawHost} estiver vazio).
     * @return registro {@link HostAndPort} com host, porta e flag SSL resolvidos.
     * @throws IllegalStateException se nenhum host válido for informado.
     */
    static HostAndPort parseEndpointStrings(boolean ssl, String rawHost, String serverUrl) {
        String effective = (rawHost != null && !rawHost.isBlank()) ? rawHost : serverUrl;
        if (effective == null || effective.isBlank()) {
            throw new IllegalStateException("Empty host in PingFederate LDAP Data Store.");
        }
        String firstToken = effective.trim().split("[\\s,]+")[0];
        if (firstToken.startsWith("ldaps://") || firstToken.startsWith("ldap://")) {
            URI uri = URI.create(firstToken);
            boolean isSsl = "ldaps".equalsIgnoreCase(uri.getScheme());
            int port = uri.getPort() > 0 ? uri.getPort() : (isSsl ? 636 : 389);
            return new HostAndPort(uri.getHost(), port, isSsl);
        }
        int colon = firstToken.lastIndexOf(':');
        if (colon > 0 && colon < firstToken.length() - 1) {
            String host = firstToken.substring(0, colon);
            int port = Integer.parseInt(firstToken.substring(colon + 1));
            return new HostAndPort(host, port, ssl);
        }
        return new HostAndPort(firstToken, ssl ? 636 : 389, ssl);
    }

    record HostAndPort(String host, int port, boolean useSsl) {}
}
