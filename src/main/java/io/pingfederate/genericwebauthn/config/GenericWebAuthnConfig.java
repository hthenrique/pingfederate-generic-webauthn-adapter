package io.pingfederate.genericwebauthn.config;

import com.yubico.webauthn.data.ResidentKeyRequirement;
import com.yubico.webauthn.data.UserVerificationRequirement;
import io.pingfederate.genericwebauthn.security.SecurityUtils;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Immutable configuration for a Generic WebAuthn IdP Adapter instance.
 * Supports universal chaining with any upstream PingFederate adapter and
 * pluggable credential storage backends (In-Memory, LDAP, JDBC, REST API).
 */
public final class GenericWebAuthnConfig {

    public enum OperationMode {
        /** Uses chained user from previous adapter if present; otherwise allows standalone/passwordless. */
        MFA_OR_STANDALONE,
        /** Strictly requires an authenticated user from a preceding adapter in the Authentication Policy. */
        MFA_REQUIRED,
        /** Always runs in passwordless/user-entered mode, ignoring or not requiring chained user. */
        PASSWORDLESS_ONLY
    }

    public enum StorageBackend {
        IN_MEMORY,
        LDAP,
        JDBC,
        REST_API
    }

    public enum UsernameNormalization {
        NONE,
        LOWERCASE,
        STRIP_DOMAIN_PREFIX,
        STRIP_EMAIL_DOMAIN,
        LOWERCASE_AND_STRIP_DOMAIN
    }

    private final String rpId;
    private final String rpName;
    private final Set<String> allowedOrigins;

    // Chaining & Interoperability
    private final OperationMode operationMode;
    private final List<String> chainedUserAttributeKeys;
    private final UsernameNormalization usernameNormalization;
    private final boolean forwardChainedAttributes;
    private final String chainedAttributePrefix;
    private final String outputUsernameAttribute;

    // Pluggable Storage
    private final StorageBackend storageBackend;

    // LDAP settings
    private final String ldapDatastoreId;
    private final String baseDn;
    private final String ldapUsernameAttribute;
    private final String ldapCredentialAttribute;

    // JDBC settings
    private final String jdbcDatastoreId;
    private final String jdbcTableName;
    private final boolean jdbcAutoCreateTable;

    // REST API settings
    private final String restBaseUrl;
    private final String restAuthHeaderName;
    private final String restAuthHeaderValue;
    private final int restTimeoutSeconds;

    // FIDO2 & UX settings
    private final UserVerificationRequirement userVerification;
    private final ResidentKeyRequirement residentKey;
    private final boolean allowSelfRegistration;
    private final boolean allowPasswordless;
    private final boolean allowCredentialReset;
    private final String templateName;
    private final String uiTitle;
    private final String uiSubtitle;
    private final String uiAccentColor;

    /**
     * Construtor privado que inicializa a configuração imutável a partir do {@link Builder}.
     *
     * @param builder instância do construtor contendo os valores configurados.
     */
    private GenericWebAuthnConfig(Builder builder) {
        this.rpId = builder.rpId;
        this.rpName = builder.rpName;
        this.allowedOrigins = Collections.unmodifiableSet(new LinkedHashSet<>(builder.allowedOrigins));
        this.operationMode = builder.operationMode;
        this.chainedUserAttributeKeys = List.copyOf(builder.chainedUserAttributeKeys);
        this.usernameNormalization = builder.usernameNormalization;
        this.forwardChainedAttributes = builder.forwardChainedAttributes;
        this.chainedAttributePrefix = builder.chainedAttributePrefix == null ? "" : builder.chainedAttributePrefix.trim();
        this.outputUsernameAttribute = (builder.outputUsernameAttribute == null || builder.outputUsernameAttribute.isBlank())
                ? "username"
                : builder.outputUsernameAttribute.trim();
        this.storageBackend = builder.storageBackend;
        this.ldapDatastoreId = builder.ldapDatastoreId;
        this.baseDn = builder.baseDn;
        this.ldapUsernameAttribute = builder.ldapUsernameAttribute;
        this.ldapCredentialAttribute = builder.ldapCredentialAttribute;
        this.jdbcDatastoreId = builder.jdbcDatastoreId;
        this.jdbcTableName = SecurityUtils.sanitizeTableName(builder.jdbcTableName, "pf_webauthn_credentials");
        this.jdbcAutoCreateTable = builder.jdbcAutoCreateTable;
        this.restBaseUrl = builder.restBaseUrl;
        this.restAuthHeaderName = builder.restAuthHeaderName;
        this.restAuthHeaderValue = builder.restAuthHeaderValue;
        this.restTimeoutSeconds = Math.max(1, Math.min(builder.restTimeoutSeconds, 60));
        this.userVerification = builder.userVerification;
        this.residentKey = builder.residentKey;
        this.allowSelfRegistration = builder.allowSelfRegistration;
        this.allowPasswordless = builder.allowPasswordless;
        this.allowCredentialReset = builder.allowCredentialReset;
        this.templateName = builder.templateName;
        this.uiTitle = builder.uiTitle;
        this.uiSubtitle = builder.uiSubtitle;
        this.uiAccentColor = SecurityUtils.sanitizeHexColor(builder.uiAccentColor, "#2563eb");
    }

    /**
     * Cria uma nova instância de {@link Builder} para construir uma configuração {@link GenericWebAuthnConfig}.
     *
     * @return novo {@link Builder} com os valores padrão.
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Normaliza um nome de usuário bruto proveniente de um adaptador anterior ou da entrada do usuário
     * de acordo com a estratégia configurada em {@link UsernameNormalization}.
     *
     * @param rawUsername nome de usuário bruto a ser normalizado.
     * @return nome de usuário normalizado, ou {@code null} se a entrada for nula ou vazia.
     */
    public String normalizeUsername(String rawUsername) {
        if (rawUsername == null) {
            return null;
        }
        String value = rawUsername.trim();
        if (value.isEmpty()) {
            return null;
        }
        return switch (usernameNormalization) {
            case NONE -> value;
            case LOWERCASE -> value.toLowerCase(Locale.ROOT);
            case STRIP_DOMAIN_PREFIX -> stripDomainPrefix(value);
            case STRIP_EMAIL_DOMAIN -> stripEmailDomain(value);
            case LOWERCASE_AND_STRIP_DOMAIN -> stripEmailDomain(stripDomainPrefix(value)).toLowerCase(Locale.ROOT);
        };
    }

    /**
     * Remove o prefixo de domínio no formato {@code CORP\\jdoe} do nome de usuário informado.
     *
     * @param value nome de usuário possivelmente prefixado com domínio.
     * @return nome de usuário sem o prefixo de domínio, ou o valor original se não houver barra invertida.
     */
    private static String stripDomainPrefix(String value) {
        int slashIdx = value.indexOf('\\');
        return (slashIdx >= 0 && slashIdx < value.length() - 1) ? value.substring(slashIdx + 1) : value;
    }

    /**
     * Remove o sufixo de domínio de e-mail ({@code @dominio}) do nome de usuário informado.
     *
     * @param value nome de usuário ou endereço de e-mail.
     * @return parte local antes do {@code @}, ou o valor original se não houver {@code @} após o primeiro caractere.
     */
    private static String stripEmailDomain(String value) {
        int atIdx = value.indexOf('@');
        return (atIdx > 0) ? value.substring(0, atIdx) : value;
    }

    /** @return identificador da Relying Party (RP ID). */
    public String getRpId() { return rpId; }
    /** @return nome de exibição da Relying Party (RP Name). */
    public String getRpName() { return rpName; }
    /** @return conjunto imutável de origens permitidas para cerimônias WebAuthn. */
    public Set<String> getAllowedOrigins() { return allowedOrigins; }
    /** @return modo de operação configurado para o adaptador. */
    public OperationMode getOperationMode() { return operationMode; }
    /** @return lista ordenada de chaves de atributos usadas para localizar o usuário encadeado. */
    public List<String> getChainedUserAttributeKeys() { return chainedUserAttributeKeys; }
    /** @return estratégia de normalização aplicada aos nomes de usuário. */
    public UsernameNormalization getUsernameNormalization() { return usernameNormalization; }
    /** @return {@code true} se os atributos encadeados devem ser encaminhados na saída. */
    public boolean isForwardChainedAttributes() { return forwardChainedAttributes; }
    /** @return prefixo opcional aplicado aos atributos encadeados encaminhados. */
    public String getChainedAttributePrefix() { return chainedAttributePrefix; }
    /** @return nome do atributo de saída que conterá o nome de usuário autenticado. */
    public String getOutputUsernameAttribute() { return outputUsernameAttribute; }
    /** @return backend de armazenamento selecionado para persistência de credenciais. */
    public StorageBackend getStorageBackend() { return storageBackend; }
    /** @return identificador do datastore LDAP configurado no PingFederate. */
    public String getLdapDatastoreId() { return ldapDatastoreId; }
    /** @return Base DN utilizado nas buscas LDAP. */
    public String getBaseDn() { return baseDn; }
    /** @return nome do atributo LDAP usado para localizar o usuário. */
    public String getLdapUsernameAttribute() { return ldapUsernameAttribute; }
    /** @return nome do atributo LDAP usado para armazenar as credenciais WebAuthn. */
    public String getLdapCredentialAttribute() { return ldapCredentialAttribute; }
    /** @return identificador do datastore JDBC configurado no PingFederate. */
    public String getJdbcDatastoreId() { return jdbcDatastoreId; }
    /** @return nome sanitizado da tabela JDBC onde as credenciais são armazenadas. */
    public String getJdbcTableName() { return jdbcTableName; }
    /** @return {@code true} se a tabela JDBC deve ser criada automaticamente caso não exista. */
    public boolean isJdbcAutoCreateTable() { return jdbcAutoCreateTable; }
    /** @return URL base do serviço REST de armazenamento de credenciais. */
    public String getRestBaseUrl() { return restBaseUrl; }
    /** @return nome do cabeçalho HTTP de autenticação enviado nas chamadas REST. */
    public String getRestAuthHeaderName() { return restAuthHeaderName; }
    /** @return valor do cabeçalho HTTP de autenticação enviado nas chamadas REST. */
    public String getRestAuthHeaderValue() { return restAuthHeaderValue; }
    /** @return tempo limite (em segundos) das requisições HTTP ao backend REST. */
    public int getRestTimeoutSeconds() { return restTimeoutSeconds; }
    /** @return requisito de verificação de usuário (User Verification) nas cerimônias FIDO2. */
    public UserVerificationRequirement getUserVerification() { return userVerification; }
    /** @return requisito de chave residente (Resident Key / Discoverable Credential). */
    public ResidentKeyRequirement getResidentKey() { return residentKey; }
    /** @return {@code true} se o autorregistro de novas passkeys for permitido. */
    public boolean isAllowSelfRegistration() { return allowSelfRegistration; }
    /** @return {@code true} se o fluxo sem senha (passwordless) for permitido. */
    public boolean isAllowPasswordless() { return allowPasswordless; }
    /** @return {@code true} se o usuário puder redefinir suas credenciais registradas. */
    public boolean isAllowCredentialReset() { return allowCredentialReset; }
    /** @return nome do arquivo de template HTML renderizado pelo adaptador. */
    public String getTemplateName() { return templateName; }
    /** @return título exibido na interface de autenticação. */
    public String getUiTitle() { return uiTitle; }
    /** @return subtítulo exibido na interface de autenticação. */
    public String getUiSubtitle() { return uiSubtitle; }
    /** @return cor de destaque hexadecimal exibida na interface de autenticação. */
    public String getUiAccentColor() { return uiAccentColor; }

    public static final class Builder {
        private String rpId = "localhost";
        private String rpName = "PingFederate";
        private Set<String> allowedOrigins = Set.of("https://localhost");
        private OperationMode operationMode = OperationMode.MFA_OR_STANDALONE;
        private List<String> chainedUserAttributeKeys = List.of(
                "username", "subject", "uid", "mail", "email",
                "sAMAccountName", "userPrincipalName", "sub", "SAML_SUBJECT"
        );
        private UsernameNormalization usernameNormalization = UsernameNormalization.NONE;
        private boolean forwardChainedAttributes = true;
        private String chainedAttributePrefix = "";
        private String outputUsernameAttribute = "username";
        private StorageBackend storageBackend = StorageBackend.IN_MEMORY;
        private String ldapDatastoreId = "";
        private String baseDn = "ou=people,dc=example,dc=com";
        private String ldapUsernameAttribute = "uid";
        private String ldapCredentialAttribute = "carLicense";
        private String jdbcDatastoreId = "";
        private String jdbcTableName = "pf_webauthn_credentials";
        private boolean jdbcAutoCreateTable = true;
        private String restBaseUrl = "";
        private String restAuthHeaderName = "Authorization";
        private String restAuthHeaderValue = "";
        private int restTimeoutSeconds = 5;
        private UserVerificationRequirement userVerification = UserVerificationRequirement.PREFERRED;
        private ResidentKeyRequirement residentKey = ResidentKeyRequirement.PREFERRED;
        private boolean allowSelfRegistration = true;
        private boolean allowPasswordless = true;
        private boolean allowCredentialReset = false;
        private String templateName = "generic-webauthn.authn.template.html";
        private String uiTitle = "Verificacao com Passkey / WebAuthn";
        private String uiSubtitle = "Autenticacao FIDO2 segura";
        private String uiAccentColor = "#2563eb";

        /**
         * Define o identificador da Relying Party (RP ID).
         * @param rpId domínio ou identificador da Relying Party.
         * @return esta instância de {@link Builder}.
         */
        public Builder rpId(String rpId) { this.rpId = rpId; return this; }
        /**
         * Define o nome amigável da Relying Party.
         * @param rpName nome de exibição da Relying Party.
         * @return esta instância de {@link Builder}.
         */
        public Builder rpName(String rpName) { this.rpName = rpName; return this; }
        /**
         * Define o conjunto de origens permitidas para validação WebAuthn.
         * @param allowedOrigins conjunto de URLs de origem permitidas.
         * @return esta instância de {@link Builder}.
         */
        public Builder allowedOrigins(Set<String> allowedOrigins) { this.allowedOrigins = allowedOrigins; return this; }
        /**
         * Define o modo de operação do adaptador (MFA, standalone ou passwordless).
         * @param operationMode modo de operação desejado.
         * @return esta instância de {@link Builder}.
         */
        public Builder operationMode(OperationMode operationMode) { this.operationMode = operationMode; return this; }
        /**
         * Define as chaves de atributos usadas para extrair o usuário encadeado.
         * @param keys lista ordenada de nomes de atributos.
         * @return esta instância de {@link Builder}.
         */
        public Builder chainedUserAttributeKeys(List<String> keys) { this.chainedUserAttributeKeys = keys; return this; }
        /**
         * Define a estratégia de normalização de nome de usuário.
         * @param norm estratégia de normalização.
         * @return esta instância de {@link Builder}.
         */
        public Builder usernameNormalization(UsernameNormalization norm) { this.usernameNormalization = norm; return this; }
        /**
         * Define se os atributos recebidos do adaptador anterior devem ser encaminhados.
         * @param forward {@code true} para encaminhar os atributos encadeados.
         * @return esta instância de {@link Builder}.
         */
        public Builder forwardChainedAttributes(boolean forward) { this.forwardChainedAttributes = forward; return this; }
        /**
         * Define o prefixo adicionado aos atributos encadeados encaminhados.
         * @param prefix prefixo dos atributos encaminhados.
         * @return esta instância de {@link Builder}.
         */
        public Builder chainedAttributePrefix(String prefix) { this.chainedAttributePrefix = prefix; return this; }
        /**
         * Define o nome do atributo de saída que receberá o usuário autenticado.
         * @param attr nome do atributo de saída.
         * @return esta instância de {@link Builder}.
         */
        public Builder outputUsernameAttribute(String attr) { this.outputUsernameAttribute = attr; return this; }
        /**
         * Define o backend de armazenamento de credenciais.
         * @param backend tipo de backend de armazenamento.
         * @return esta instância de {@link Builder}.
         */
        public Builder storageBackend(StorageBackend backend) { this.storageBackend = backend; return this; }
        /**
         * Define o ID do datastore LDAP no PingFederate.
         * @param id identificador do datastore LDAP.
         * @return esta instância de {@link Builder}.
         */
        public Builder ldapDatastoreId(String id) { this.ldapDatastoreId = id; return this; }
        /**
         * Define o Base DN para consultas LDAP.
         * @param baseDn Distinguished Name base da busca.
         * @return esta instância de {@link Builder}.
         */
        public Builder baseDn(String baseDn) { this.baseDn = baseDn; return this; }
        /**
         * Define o atributo LDAP que identifica o usuário.
         * @param attr nome do atributo de usuário no LDAP.
         * @return esta instância de {@link Builder}.
         */
        public Builder ldapUsernameAttribute(String attr) { this.ldapUsernameAttribute = attr; return this; }
        /**
         * Define o atributo LDAP onde as credenciais WebAuthn são gravadas.
         * @param attr nome do atributo de credencial no LDAP.
         * @return esta instância de {@link Builder}.
         */
        public Builder ldapCredentialAttribute(String attr) { this.ldapCredentialAttribute = attr; return this; }
        /**
         * Define o ID do datastore JDBC no PingFederate.
         * @param id identificador do datastore JDBC.
         * @return esta instância de {@link Builder}.
         */
        public Builder jdbcDatastoreId(String id) { this.jdbcDatastoreId = id; return this; }
        /**
         * Define o nome da tabela JDBC para persistência de credenciais.
         * @param tableName nome da tabela no banco de dados.
         * @return esta instância de {@link Builder}.
         */
        public Builder jdbcTableName(String tableName) { this.jdbcTableName = tableName; return this; }
        /**
         * Define se a tabela JDBC deve ser criada automaticamente na inicialização.
         * @param autoCreate {@code true} para habilitar a criação automática da tabela.
         * @return esta instância de {@link Builder}.
         */
        public Builder jdbcAutoCreateTable(boolean autoCreate) { this.jdbcAutoCreateTable = autoCreate; return this; }
        /**
         * Define a URL base da API REST de armazenamento.
         * @param url URL base do serviço REST.
         * @return esta instância de {@link Builder}.
         */
        public Builder restBaseUrl(String url) { this.restBaseUrl = url; return this; }
        /**
         * Define o nome do cabeçalho de autenticação para chamadas REST.
         * @param name nome do cabeçalho HTTP.
         * @return esta instância de {@link Builder}.
         */
        public Builder restAuthHeaderName(String name) { this.restAuthHeaderName = name; return this; }
        /**
         * Define o valor do cabeçalho de autenticação para chamadas REST.
         * @param value valor/token do cabeçalho HTTP.
         * @return esta instância de {@link Builder}.
         */
        public Builder restAuthHeaderValue(String value) { this.restAuthHeaderValue = value; return this; }
        /**
         * Define o timeout em segundos para requisições ao backend REST.
         * @param seconds tempo limite em segundos.
         * @return esta instância de {@link Builder}.
         */
        public Builder restTimeoutSeconds(int seconds) { this.restTimeoutSeconds = seconds; return this; }
        /**
         * Define o requisito de verificação de usuário (User Verification).
         * @param uv política de verificação de usuário.
         * @return esta instância de {@link Builder}.
         */
        public Builder userVerification(UserVerificationRequirement uv) { this.userVerification = uv; return this; }
        /**
         * Define o requisito de chave residente (Resident Key).
         * @param rk política de chave residente.
         * @return esta instância de {@link Builder}.
         */
        public Builder residentKey(ResidentKeyRequirement rk) { this.residentKey = rk; return this; }
        /**
         * Define se usuários sem passkey podem realizar o autorregistro durante a autenticação.
         * @param allow {@code true} para permitir autorregistro.
         * @return esta instância de {@link Builder}.
         */
        public Builder allowSelfRegistration(boolean allow) { this.allowSelfRegistration = allow; return this; }
        /**
         * Define se o fluxo passwordless (sem usuário encadeado) é permitido.
         * @param allow {@code true} para permitir fluxo passwordless.
         * @return esta instância de {@link Builder}.
         */
        public Builder allowPasswordless(boolean allow) { this.allowPasswordless = allow; return this; }
        /**
         * Define se o usuário pode redefinir/remover suas credenciais registradas.
         * @param allow {@code true} para permitir redefinição de credenciais.
         * @return esta instância de {@link Builder}.
         */
        public Builder allowCredentialReset(boolean allow) { this.allowCredentialReset = allow; return this; }
        /**
         * Define o nome do template HTML utilizado pelo adaptador.
         * @param name nome do arquivo de template.
         * @return esta instância de {@link Builder}.
         */
        public Builder templateName(String name) { this.templateName = name; return this; }
        /**
         * Define o título exibido na interface do usuário.
         * @param title título da página de autenticação.
         * @return esta instância de {@link Builder}.
         */
        public Builder uiTitle(String title) { this.uiTitle = title; return this; }
        /**
         * Define o subtítulo exibido na interface do usuário.
         * @param subtitle subtítulo da página de autenticação.
         * @return esta instância de {@link Builder}.
         */
        public Builder uiSubtitle(String subtitle) { this.uiSubtitle = subtitle; return this; }
        /**
         * Define a cor de destaque em hexadecimal da interface do usuário.
         * @param color código de cor hexadecimal (ex.: {@code #2563eb}).
         * @return esta instância de {@link Builder}.
         */
        public Builder uiAccentColor(String color) { this.uiAccentColor = color; return this; }

        /**
         * Constrói a instância imutável de {@link GenericWebAuthnConfig}.
         *
         * @return nova configuração {@link GenericWebAuthnConfig}.
         */
        public GenericWebAuthnConfig build() {
            return new GenericWebAuthnConfig(this);
        }
    }
}
