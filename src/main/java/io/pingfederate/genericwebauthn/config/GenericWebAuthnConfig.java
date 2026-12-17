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

    public static Builder builder() {
        return new Builder();
    }

    /**
     * Normalizes a raw username coming from an upstream adapter or user input
     * according to the configured {@link UsernameNormalization} strategy.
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

    private static String stripDomainPrefix(String value) {
        int slashIdx = value.indexOf('\\');
        return (slashIdx >= 0 && slashIdx < value.length() - 1) ? value.substring(slashIdx + 1) : value;
    }

    private static String stripEmailDomain(String value) {
        int atIdx = value.indexOf('@');
        return (atIdx > 0) ? value.substring(0, atIdx) : value;
    }

    public String getRpId() { return rpId; }
    public String getRpName() { return rpName; }
    public Set<String> getAllowedOrigins() { return allowedOrigins; }
    public OperationMode getOperationMode() { return operationMode; }
    public List<String> getChainedUserAttributeKeys() { return chainedUserAttributeKeys; }
    public UsernameNormalization getUsernameNormalization() { return usernameNormalization; }
    public boolean isForwardChainedAttributes() { return forwardChainedAttributes; }
    public String getChainedAttributePrefix() { return chainedAttributePrefix; }
    public String getOutputUsernameAttribute() { return outputUsernameAttribute; }
    public StorageBackend getStorageBackend() { return storageBackend; }
    public String getLdapDatastoreId() { return ldapDatastoreId; }
    public String getBaseDn() { return baseDn; }
    public String getLdapUsernameAttribute() { return ldapUsernameAttribute; }
    public String getLdapCredentialAttribute() { return ldapCredentialAttribute; }
    public String getJdbcDatastoreId() { return jdbcDatastoreId; }
    public String getJdbcTableName() { return jdbcTableName; }
    public boolean isJdbcAutoCreateTable() { return jdbcAutoCreateTable; }
    public String getRestBaseUrl() { return restBaseUrl; }
    public String getRestAuthHeaderName() { return restAuthHeaderName; }
    public String getRestAuthHeaderValue() { return restAuthHeaderValue; }
    public int getRestTimeoutSeconds() { return restTimeoutSeconds; }
    public UserVerificationRequirement getUserVerification() { return userVerification; }
    public ResidentKeyRequirement getResidentKey() { return residentKey; }
    public boolean isAllowSelfRegistration() { return allowSelfRegistration; }
    public boolean isAllowPasswordless() { return allowPasswordless; }
    public boolean isAllowCredentialReset() { return allowCredentialReset; }
    public String getTemplateName() { return templateName; }
    public String getUiTitle() { return uiTitle; }
    public String getUiSubtitle() { return uiSubtitle; }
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

        public Builder rpId(String rpId) { this.rpId = rpId; return this; }
        public Builder rpName(String rpName) { this.rpName = rpName; return this; }
        public Builder allowedOrigins(Set<String> allowedOrigins) { this.allowedOrigins = allowedOrigins; return this; }
        public Builder operationMode(OperationMode operationMode) { this.operationMode = operationMode; return this; }
        public Builder chainedUserAttributeKeys(List<String> keys) { this.chainedUserAttributeKeys = keys; return this; }
        public Builder usernameNormalization(UsernameNormalization norm) { this.usernameNormalization = norm; return this; }
        public Builder forwardChainedAttributes(boolean forward) { this.forwardChainedAttributes = forward; return this; }
        public Builder chainedAttributePrefix(String prefix) { this.chainedAttributePrefix = prefix; return this; }
        public Builder outputUsernameAttribute(String attr) { this.outputUsernameAttribute = attr; return this; }
        public Builder storageBackend(StorageBackend backend) { this.storageBackend = backend; return this; }
        public Builder ldapDatastoreId(String id) { this.ldapDatastoreId = id; return this; }
        public Builder baseDn(String baseDn) { this.baseDn = baseDn; return this; }
        public Builder ldapUsernameAttribute(String attr) { this.ldapUsernameAttribute = attr; return this; }
        public Builder ldapCredentialAttribute(String attr) { this.ldapCredentialAttribute = attr; return this; }
        public Builder jdbcDatastoreId(String id) { this.jdbcDatastoreId = id; return this; }
        public Builder jdbcTableName(String tableName) { this.jdbcTableName = tableName; return this; }
        public Builder jdbcAutoCreateTable(boolean autoCreate) { this.jdbcAutoCreateTable = autoCreate; return this; }
        public Builder restBaseUrl(String url) { this.restBaseUrl = url; return this; }
        public Builder restAuthHeaderName(String name) { this.restAuthHeaderName = name; return this; }
        public Builder restAuthHeaderValue(String value) { this.restAuthHeaderValue = value; return this; }
        public Builder restTimeoutSeconds(int seconds) { this.restTimeoutSeconds = seconds; return this; }
        public Builder userVerification(UserVerificationRequirement uv) { this.userVerification = uv; return this; }
        public Builder residentKey(ResidentKeyRequirement rk) { this.residentKey = rk; return this; }
        public Builder allowSelfRegistration(boolean allow) { this.allowSelfRegistration = allow; return this; }
        public Builder allowPasswordless(boolean allow) { this.allowPasswordless = allow; return this; }
        public Builder allowCredentialReset(boolean allow) { this.allowCredentialReset = allow; return this; }
        public Builder templateName(String name) { this.templateName = name; return this; }
        public Builder uiTitle(String title) { this.uiTitle = title; return this; }
        public Builder uiSubtitle(String subtitle) { this.uiSubtitle = subtitle; return this; }
        public Builder uiAccentColor(String color) { this.uiAccentColor = color; return this; }

        public GenericWebAuthnConfig build() {
            return new GenericWebAuthnConfig(this);
        }
    }
}
