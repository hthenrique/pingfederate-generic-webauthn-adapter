package io.pingfederate.genericwebauthn.adapter;

import com.pingidentity.access.BaseUrlAccessor;
import com.pingidentity.sdk.AuthnAdapterResponse;
import com.pingidentity.sdk.AuthnAdapterResponse.AUTHN_STATUS;
import com.pingidentity.sdk.IdpAuthenticationAdapterV2;
import com.pingidentity.sdk.locale.LanguagePackMessages;
import com.pingidentity.sdk.locale.LocaleUtil;
import com.pingidentity.sdk.template.TemplateRendererUtil;
import com.pingidentity.sdk.template.TemplateRendererUtilException;
import com.yubico.webauthn.data.ResidentKeyRequirement;
import com.yubico.webauthn.data.UserVerificationRequirement;
import io.pingfederate.genericwebauthn.config.GenericWebAuthnConfig;
import io.pingfederate.genericwebauthn.config.GenericWebAuthnConfig.OperationMode;
import io.pingfederate.genericwebauthn.config.GenericWebAuthnConfig.StorageBackend;
import io.pingfederate.genericwebauthn.config.GenericWebAuthnConfig.UsernameNormalization;
import io.pingfederate.genericwebauthn.model.StoredWebAuthnCredential;
import io.pingfederate.genericwebauthn.security.SecurityUtils;
import io.pingfederate.genericwebauthn.service.WebAuthnCeremonyService;
import io.pingfederate.genericwebauthn.service.WebAuthnCeremonyService.AssertionChallenge;
import io.pingfederate.genericwebauthn.service.WebAuthnCeremonyService.RegistrationChallenge;
import io.pingfederate.genericwebauthn.service.WebAuthnCeremonyService.VerifiedAuthnResult;
import io.pingfederate.genericwebauthn.store.InMemoryWebAuthnCredentialStore;
import io.pingfederate.genericwebauthn.store.JdbcWebAuthnCredentialStore;
import io.pingfederate.genericwebauthn.store.LdapWebAuthnCredentialStore;
import io.pingfederate.genericwebauthn.store.RestWebAuthnCredentialStore;
import io.pingfederate.genericwebauthn.store.WebAuthnCredentialStore;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.sourceid.saml20.adapter.AuthnAdapterException;
import org.sourceid.saml20.adapter.attribute.AttributeValue;
import org.sourceid.saml20.adapter.conf.Configuration;
import org.sourceid.saml20.adapter.gui.AbstractSelectionFieldDescriptor.OptionValue;
import org.sourceid.saml20.adapter.gui.AdapterConfigurationGuiDescriptor;
import org.sourceid.saml20.adapter.gui.CheckBoxFieldDescriptor;
import org.sourceid.saml20.adapter.gui.JdbcDatastoreFieldDescriptor;
import org.sourceid.saml20.adapter.gui.LdapDatastoreFieldDescriptor;
import org.sourceid.saml20.adapter.gui.SelectFieldDescriptor;
import org.sourceid.saml20.adapter.gui.TextFieldDescriptor;
import org.sourceid.saml20.adapter.gui.validation.impl.RequiredFieldValidator;
import org.sourceid.saml20.adapter.idp.authn.AuthnPolicy;
import org.sourceid.saml20.adapter.idp.authn.IdpAuthnAdapterDescriptor;
import org.sourceid.saml20.adapter.state.TransactionalStateSupport;
import org.sourceid.util.log.AttributeMap;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Generic, highly configurable PingFederate IdP Authentication Adapter (WebAuthn / FIDO2 / Passkeys).
 *
 * Designed to work seamlessly alongside ANY other PingFederate adapter in an Authentication Policy:
 * - Configurable chained attribute keys (supports HTML Form, Identifier First, Kerberos, X.509, OIDC, SAML, custom adapters).
 * - Configurable username normalization (lowercase, strip domain prefix/email domain).
 * - Configurable operation modes (MFA_OR_STANDALONE, MFA_REQUIRED, PASSWORDLESS_ONLY).
 * - Optional forwarding of all upstream chained attributes into the downstream contract.
 * - Pluggable credential storage backends (In-Memory, LDAP, JDBC, REST API).
 * - Auto-derivation of rpId and Allowed Origins from PingFederate Base URL when set to "auto".
 */
public class GenericWebAuthnIdpAdapter implements IdpAuthenticationAdapterV2 {

    private static final Log log = LogFactory.getLog(GenericWebAuthnIdpAdapter.class);

    public static final String ADAPTER_TYPE = "Generic WebAuthn / FIDO2 IdP Adapter";
    public static final String ADAPTER_VERSION = "1.0.0";
    public static final String DEFAULT_TEMPLATE = "generic-webauthn.authn.template.html";

    // GUI Fields - Relying Party
    public static final String FIELD_RP_ID = "Relying Party ID (rpId)";
    public static final String FIELD_RP_NAME = "Relying Party Name";
    public static final String FIELD_ALLOWED_ORIGINS = "Allowed Origins";

    // GUI Fields - Chaining & Interoperability
    public static final String FIELD_OPERATION_MODE = "Operation Mode";
    public static final String FIELD_CHAINED_ATTR_KEYS = "Chained User ID Attribute Keys";
    public static final String FIELD_USERNAME_NORMALIZATION = "Username Normalization";
    public static final String FIELD_FORWARD_CHAINED_ATTRS = "Forward Upstream Chained Attributes";
    public static final String FIELD_CHAINED_ATTR_PREFIX = "Forwarded Attribute Prefix";
    public static final String FIELD_OUTPUT_USERNAME_ATTR = "Output Username Attribute Name";

    // GUI Fields - Pluggable Storage
    public static final String FIELD_STORAGE_BACKEND = "Credential Storage Backend";
    public static final String FIELD_LDAP_DATASTORE = "LDAP Data Store";
    public static final String FIELD_BASE_DN = "LDAP Base DN";
    public static final String FIELD_LDAP_USERNAME_ATTR = "LDAP Username Attribute";
    public static final String FIELD_LDAP_CREDENTIAL_ATTR = "LDAP Credential Attribute";
    public static final String FIELD_JDBC_DATASTORE = "JDBC Data Store";
    public static final String FIELD_JDBC_TABLE_NAME = "JDBC Table Name";
    public static final String FIELD_JDBC_AUTO_CREATE = "JDBC Auto-Create Table";
    public static final String FIELD_REST_BASE_URL = "REST Store Base URL";
    public static final String FIELD_REST_AUTH_HEADER_NAME = "REST Auth Header Name";
    public static final String FIELD_REST_AUTH_HEADER_VALUE = "REST Auth Header Value";
    public static final String FIELD_REST_TIMEOUT_SECONDS = "REST Timeout (Seconds)";

    // GUI Fields - FIDO2 & UX
    public static final String FIELD_USER_VERIFICATION = "User Verification Requirement";
    public static final String FIELD_RESIDENT_KEY = "Passkey / Resident Key Requirement";
    public static final String FIELD_ALLOW_SELF_REGISTRATION = "Allow Self-Registration on First Login";
    public static final String FIELD_ALLOW_PASSWORDLESS = "Allow Passwordless Passkey Login";
    public static final String FIELD_ALLOW_CREDENTIAL_RESET = "Allow Clear Passkeys Button";
    public static final String FIELD_TEMPLATE_NAME = "HTML Template Name";
    public static final String FIELD_UI_TITLE = "UI Title";
    public static final String FIELD_UI_SUBTITLE = "UI Subtitle";
    public static final String FIELD_UI_ACCENT_COLOR = "UI Accent Color (Hex)";

    // Output Contract Attributes
    public static final String ATTR_USERNAME = "username";
    public static final String ATTR_RAW_CHAINED_USERNAME = "rawChainedUsername";
    public static final String ATTR_CREDENTIAL_ID = "credentialId";
    public static final String ATTR_AUTHN_METHOD = "authnMethod";
    public static final String ATTR_USER_VERIFIED = "userVerified";
    public static final String ATTR_STORAGE_BACKEND = "storageBackend";

    // Transactional State Keys
    private static final String STATE_CSRF_TOKEN = "gwa.csrfToken";
    private static final String STATE_CEREMONY_TYPE = "gwa.ceremonyType";
    private static final String STATE_CEREMONY_JSON = "gwa.ceremonyJson";
    private static final String STATE_LOCKED_USERNAME = "gwa.lockedUsername";
    private static final String STATE_RAW_CHAINED_USER = "gwa.rawChainedUser";
    private static final String STATE_ACTIVE_USERNAME = "gwa.activeUsername";
    private static final String STATE_CHAINED_ATTRS = "gwa.chainedAttrs";

    private static final String CEREMONY_REGISTER = "register";
    private static final String CEREMONY_AUTHENTICATE = "authenticate";
    private static final String CEREMONY_IDENTIFY = "identify";

    // POST Form Parameters
    private static final String PARAM_ACTION = "pf.webauthn.action";
    private static final String PARAM_CSRF = "pf.webauthn.csrf";
    private static final String PARAM_USERNAME = "pf.webauthn.username";
    private static final String PARAM_CREDENTIAL_JSON = "pf.webauthn.credential";
    private static final String PARAM_NICKNAME = "pf.webauthn.nickname";

    private volatile IdpAuthnAdapterDescriptor descriptor;
    private volatile GenericWebAuthnConfig adapterConfig;
    private volatile WebAuthnCeremonyService ceremonyService;
    private final InMemoryWebAuthnCredentialStore sharedInMemoryStore = new InMemoryWebAuthnCredentialStore();

    public GenericWebAuthnIdpAdapter() {
    }

    public GenericWebAuthnIdpAdapter(GenericWebAuthnConfig config, WebAuthnCeremonyService ceremonyService) {
        this.adapterConfig = config;
        this.ceremonyService = ceremonyService;
    }

    private IdpAuthnAdapterDescriptor buildDescriptor() {
        AdapterConfigurationGuiDescriptor gui = new AdapterConfigurationGuiDescriptor(
                "Generic WebAuthn / FIDO2 / Passkeys IdP Adapter designed to chain with any upstream PingFederate adapter and pluggable credential stores."
        );

        // --- Relying Party ---
        TextFieldDescriptor rpIdField = new TextFieldDescriptor(
                FIELD_RP_ID,
                "WebAuthn Relying Party ID (domain, e.g. sso.example.com). Use 'auto' to derive from PingFederate Base URL."
        );
        rpIdField.setDefaultValue("auto");
        rpIdField.addValidator(new RequiredFieldValidator());
        gui.addField(rpIdField);

        TextFieldDescriptor rpNameField = new TextFieldDescriptor(
                FIELD_RP_NAME,
                "Friendly Relying Party name displayed by authenticators."
        );
        rpNameField.setDefaultValue("PingFederate");
        rpNameField.addValidator(new RequiredFieldValidator());
        gui.addField(rpNameField);

        TextFieldDescriptor originsField = new TextFieldDescriptor(
                FIELD_ALLOWED_ORIGINS,
                "Comma-separated HTTPS origins (e.g. https://sso.example.com). Use 'auto' to derive from PingFederate Base URL."
        );
        originsField.setDefaultValue("auto");
        originsField.addValidator(new RequiredFieldValidator());
        gui.addField(originsField);

        // --- Chaining & Interoperability ---
        SelectFieldDescriptor modeField = new SelectFieldDescriptor(
                FIELD_OPERATION_MODE,
                "How this adapter interacts with preceding adapters in an Authentication Policy.",
                List.of(
                        new OptionValue("MFA or Standalone (Auto-detect chained user)", OperationMode.MFA_OR_STANDALONE.name()),
                        new OptionValue("MFA Required (Fail if no chained user)", OperationMode.MFA_REQUIRED.name()),
                        new OptionValue("Passwordless Only (Ignore chained user)", OperationMode.PASSWORDLESS_ONLY.name())
                )
        );
        modeField.setDefaultValue(OperationMode.MFA_OR_STANDALONE.name());
        gui.addField(modeField);

        TextFieldDescriptor chainedKeysField = new TextFieldDescriptor(
                FIELD_CHAINED_ATTR_KEYS,
                "Comma-separated list of chained attribute keys (in priority order) to extract the user ID from any previous adapter."
        );
        chainedKeysField.setDefaultValue("username, subject, uid, mail, email, sAMAccountName, userPrincipalName, sub, SAML_SUBJECT");
        chainedKeysField.addValidator(new RequiredFieldValidator());
        gui.addField(chainedKeysField);

        SelectFieldDescriptor normField = new SelectFieldDescriptor(
                FIELD_USERNAME_NORMALIZATION,
                "Normalization applied to the extracted username before looking up/saving WebAuthn credentials.",
                List.of(
                        new OptionValue("None (Use exact value)", UsernameNormalization.NONE.name()),
                        new OptionValue("Lowercase", UsernameNormalization.LOWERCASE.name()),
                        new OptionValue("Strip Domain Prefix (CORP\\user -> user)", UsernameNormalization.STRIP_DOMAIN_PREFIX.name()),
                        new OptionValue("Strip Email Domain (user@corp.com -> user)", UsernameNormalization.STRIP_EMAIL_DOMAIN.name()),
                        new OptionValue("Lowercase & Strip Domain/Email", UsernameNormalization.LOWERCASE_AND_STRIP_DOMAIN.name())
                )
        );
        normField.setDefaultValue(UsernameNormalization.NONE.name());
        gui.addField(normField);

        CheckBoxFieldDescriptor forwardAttrsField = new CheckBoxFieldDescriptor(
                FIELD_FORWARD_CHAINED_ATTRS,
                "Forward all attributes from the previous adapter into this adapter's output contract."
        );
        forwardAttrsField.setDefaultValue(true);
        gui.addField(forwardAttrsField);

        TextFieldDescriptor prefixField = new TextFieldDescriptor(
                FIELD_CHAINED_ATTR_PREFIX,
                "Optional prefix for forwarded chained attributes (leave blank to preserve original names)."
        );
        prefixField.setDefaultValue("");
        gui.addField(prefixField);

        TextFieldDescriptor outUserField = new TextFieldDescriptor(
                FIELD_OUTPUT_USERNAME_ATTR,
                "Output attribute name for the authenticated WebAuthn username (default: username)."
        );
        outUserField.setDefaultValue(ATTR_USERNAME);
        outUserField.addValidator(new RequiredFieldValidator());
        gui.addField(outUserField);

        // --- Pluggable Storage ---
        SelectFieldDescriptor storageField = new SelectFieldDescriptor(
                FIELD_STORAGE_BACKEND,
                "Where WebAuthn public key credentials are persisted.",
                List.of(
                        new OptionValue("In-Memory (Lab / Dev / Testing)", StorageBackend.IN_MEMORY.name()),
                        new OptionValue("LDAP Data Store (PingDirectory / AD / OpenLDAP)", StorageBackend.LDAP.name()),
                        new OptionValue("JDBC Data Store (PostgreSQL / MySQL / SQL)", StorageBackend.JDBC.name()),
                        new OptionValue("External REST API (JSON HTTP Endpoint)", StorageBackend.REST_API.name())
                )
        );
        storageField.setDefaultValue(StorageBackend.IN_MEMORY.name());
        gui.addField(storageField);

        LdapDatastoreFieldDescriptor ldapField = new LdapDatastoreFieldDescriptor(
                FIELD_LDAP_DATASTORE,
                "PingFederate LDAP Data Store (used when Storage Backend = LDAP)."
        );
        gui.addField(ldapField);

        TextFieldDescriptor baseDnField = new TextFieldDescriptor(
                FIELD_BASE_DN,
                "LDAP Base DN for user lookup (used when Storage Backend = LDAP)."
        );
        baseDnField.setDefaultValue("ou=people,dc=example,dc=com");
        gui.addField(baseDnField);

        TextFieldDescriptor ldapUserAttrField = new TextFieldDescriptor(
                FIELD_LDAP_USERNAME_ATTR,
                "LDAP username attribute (e.g. uid, mail, sAMAccountName)."
        );
        ldapUserAttrField.setDefaultValue("uid");
        gui.addField(ldapUserAttrField);

        TextFieldDescriptor ldapCredAttrField = new TextFieldDescriptor(
                FIELD_LDAP_CREDENTIAL_ATTR,
                "Multivalued LDAP attribute for storing WebAuthn credentials (e.g. carLicense, labeledURI)."
        );
        ldapCredAttrField.setDefaultValue("carLicense");
        gui.addField(ldapCredAttrField);

        JdbcDatastoreFieldDescriptor jdbcField = new JdbcDatastoreFieldDescriptor(
                FIELD_JDBC_DATASTORE,
                "PingFederate JDBC Data Store (used when Storage Backend = JDBC)."
        );
        gui.addField(jdbcField);

        TextFieldDescriptor jdbcTableField = new TextFieldDescriptor(
                FIELD_JDBC_TABLE_NAME,
                "SQL table name for WebAuthn credentials (used when Storage Backend = JDBC)."
        );
        jdbcTableField.setDefaultValue("pf_webauthn_credentials");
        gui.addField(jdbcTableField);

        CheckBoxFieldDescriptor jdbcAutoCreateField = new CheckBoxFieldDescriptor(
                FIELD_JDBC_AUTO_CREATE,
                "Automatically run CREATE TABLE IF NOT EXISTS on first JDBC connection."
        );
        jdbcAutoCreateField.setDefaultValue(true);
        gui.addField(jdbcAutoCreateField);

        TextFieldDescriptor restUrlField = new TextFieldDescriptor(
                FIELD_REST_BASE_URL,
                "Base URL of external REST credential store (used when Storage Backend = REST_API)."
        );
        restUrlField.setDefaultValue("");
        gui.addField(restUrlField);

        TextFieldDescriptor restHeaderNameField = new TextFieldDescriptor(
                FIELD_REST_AUTH_HEADER_NAME,
                "Optional HTTP header name for REST API authentication (e.g. Authorization, X-API-Key)."
        );
        restHeaderNameField.setDefaultValue("Authorization");
        gui.addField(restHeaderNameField);

        TextFieldDescriptor restHeaderValField = new TextFieldDescriptor(
                FIELD_REST_AUTH_HEADER_VALUE,
                "Optional HTTP header value for REST API authentication (e.g. Bearer <token>)."
        );
        restHeaderValField.setDefaultValue("");
        gui.addField(restHeaderValField);

        TextFieldDescriptor restTimeoutField = new TextFieldDescriptor(
                FIELD_REST_TIMEOUT_SECONDS,
                "REST API HTTP timeout in seconds (1-60)."
        );
        restTimeoutField.setDefaultValue("5");
        gui.addField(restTimeoutField);

        // --- FIDO2 & UX ---
        SelectFieldDescriptor uvField = new SelectFieldDescriptor(
                FIELD_USER_VERIFICATION,
                "Authenticator user verification requirement (PIN / Biometrics).",
                List.of(
                        new OptionValue("Preferred (Recommended)", "PREFERRED"),
                        new OptionValue("Required", "REQUIRED"),
                        new OptionValue("Discouraged", "DISCOURAGED")
                )
        );
        uvField.setDefaultValue("PREFERRED");
        gui.addField(uvField);

        SelectFieldDescriptor rkField = new SelectFieldDescriptor(
                FIELD_RESIDENT_KEY,
                "Passkey / Discoverable Credential (Resident Key) requirement.",
                List.of(
                        new OptionValue("Preferred (Recommended)", "PREFERRED"),
                        new OptionValue("Required (Passkey Discoverable)", "REQUIRED"),
                        new OptionValue("Discouraged", "DISCOURAGED")
                )
        );
        rkField.setDefaultValue("PREFERRED");
        gui.addField(rkField);

        CheckBoxFieldDescriptor selfRegField = new CheckBoxFieldDescriptor(
                FIELD_ALLOW_SELF_REGISTRATION,
                "Allow users without registered credentials to register a new Passkey during login."
        );
        selfRegField.setDefaultValue(true);
        gui.addField(selfRegField);

        CheckBoxFieldDescriptor passwordlessField = new CheckBoxFieldDescriptor(
                FIELD_ALLOW_PASSWORDLESS,
                "Enable Passkey Discoverable (usernameless) login button when no chained user is locked."
        );
        passwordlessField.setDefaultValue(true);
        gui.addField(passwordlessField);

        CheckBoxFieldDescriptor resetField = new CheckBoxFieldDescriptor(
                FIELD_ALLOW_CREDENTIAL_RESET,
                "Show 'Clear Registered Passkeys' button (useful for lab/testing or self-service reset)."
        );
        resetField.setDefaultValue(false);
        gui.addField(resetField);

        TextFieldDescriptor templateField = new TextFieldDescriptor(
                FIELD_TEMPLATE_NAME,
                "Velocity HTML template file under server/default/conf/template/."
        );
        templateField.setDefaultValue(DEFAULT_TEMPLATE);
        templateField.addValidator(new RequiredFieldValidator());
        gui.addField(templateField);

        TextFieldDescriptor titleField = new TextFieldDescriptor(
                FIELD_UI_TITLE,
                "Customizable heading shown on the WebAuthn screen."
        );
        titleField.setDefaultValue("Verificacao com Passkey / WebAuthn");
        gui.addField(titleField);

        TextFieldDescriptor subtitleField = new TextFieldDescriptor(
                FIELD_UI_SUBTITLE,
                "Customizable subtitle shown on the WebAuthn screen."
        );
        subtitleField.setDefaultValue("Autenticacao FIDO2 segura");
        gui.addField(subtitleField);

        TextFieldDescriptor accentField = new TextFieldDescriptor(
                FIELD_UI_ACCENT_COLOR,
                "Primary accent color in Hex format (e.g. #2563eb)."
        );
        accentField.setDefaultValue("#2563eb");
        gui.addField(accentField);

        Set<String> contract = new LinkedHashSet<>(Arrays.asList(
                ATTR_USERNAME,
                ATTR_RAW_CHAINED_USERNAME,
                ATTR_CREDENTIAL_ID,
                ATTR_AUTHN_METHOD,
                ATTR_USER_VERIFIED,
                ATTR_STORAGE_BACKEND
        ));

        IdpAuthnAdapterDescriptor desc = new IdpAuthnAdapterDescriptor(
                this,
                ADAPTER_TYPE,
                contract,
                true,
                gui,
                false,
                ADAPTER_VERSION
        );
        desc.setSupportsExtendedContract(true);
        return desc;
    }

    @Override
    public IdpAuthnAdapterDescriptor getAdapterDescriptor() {
        IdpAuthnAdapterDescriptor current = this.descriptor;
        if (current == null) {
            current = buildDescriptor();
            this.descriptor = current;
        }
        return current;
    }

    @Override
    public void configure(Configuration configuration) {
        String rawRpId = trimOrDefault(configuration.getFieldValue(FIELD_RP_ID), "auto");
        String rawOrigins = trimOrDefault(configuration.getFieldValue(FIELD_ALLOWED_ORIGINS), "auto");

        String resolvedRpId = resolveRpId(rawRpId);
        Set<String> resolvedOrigins = resolveAllowedOrigins(rawOrigins, resolvedRpId);

        String rpName = trimOrDefault(configuration.getFieldValue(FIELD_RP_NAME), "PingFederate");
        OperationMode mode = parseEnum(OperationMode.class, configuration.getFieldValue(FIELD_OPERATION_MODE), OperationMode.MFA_OR_STANDALONE);
        List<String> chainedKeys = parseCsvList(
                trimOrDefault(configuration.getFieldValue(FIELD_CHAINED_ATTR_KEYS), "username,subject,uid,mail,email,sAMAccountName,userPrincipalName,sub,SAML_SUBJECT")
        );
        UsernameNormalization norm = parseEnum(UsernameNormalization.class, configuration.getFieldValue(FIELD_USERNAME_NORMALIZATION), UsernameNormalization.NONE);
        boolean forwardChained = configuration.getBooleanFieldValue(FIELD_FORWARD_CHAINED_ATTRS);
        String chainedPrefix = trimOrDefault(configuration.getFieldValue(FIELD_CHAINED_ATTR_PREFIX), "");
        String outUserAttr = trimOrDefault(configuration.getFieldValue(FIELD_OUTPUT_USERNAME_ATTR), ATTR_USERNAME);

        StorageBackend backend = parseEnum(StorageBackend.class, configuration.getFieldValue(FIELD_STORAGE_BACKEND), StorageBackend.IN_MEMORY);
        String ldapId = trimOrDefault(configuration.getFieldValue(FIELD_LDAP_DATASTORE), "");
        String baseDn = trimOrDefault(configuration.getFieldValue(FIELD_BASE_DN), "ou=people,dc=example,dc=com");
        String ldapUserAttr = trimOrDefault(configuration.getFieldValue(FIELD_LDAP_USERNAME_ATTR), "uid");
        String ldapCredAttr = trimOrDefault(configuration.getFieldValue(FIELD_LDAP_CREDENTIAL_ATTR), "carLicense");

        String jdbcId = trimOrDefault(configuration.getFieldValue(FIELD_JDBC_DATASTORE), "");
        String jdbcTable = trimOrDefault(configuration.getFieldValue(FIELD_JDBC_TABLE_NAME), "pf_webauthn_credentials");
        boolean jdbcAutoCreate = configuration.getBooleanFieldValue(FIELD_JDBC_AUTO_CREATE);

        String restUrl = trimOrDefault(configuration.getFieldValue(FIELD_REST_BASE_URL), "");
        String restHeaderName = trimOrDefault(configuration.getFieldValue(FIELD_REST_AUTH_HEADER_NAME), "Authorization");
        String restHeaderVal = trimOrDefault(configuration.getFieldValue(FIELD_REST_AUTH_HEADER_VALUE), "");
        int restTimeout = parseIntOrDefault(configuration.getFieldValue(FIELD_REST_TIMEOUT_SECONDS), 5);

        UserVerificationRequirement uv = parseEnum(UserVerificationRequirement.class, configuration.getFieldValue(FIELD_USER_VERIFICATION), UserVerificationRequirement.PREFERRED);
        ResidentKeyRequirement rk = parseEnum(ResidentKeyRequirement.class, configuration.getFieldValue(FIELD_RESIDENT_KEY), ResidentKeyRequirement.PREFERRED);

        boolean allowSelfReg = configuration.getBooleanFieldValue(FIELD_ALLOW_SELF_REGISTRATION);
        boolean allowPasswordless = configuration.getBooleanFieldValue(FIELD_ALLOW_PASSWORDLESS);
        boolean allowReset = configuration.getBooleanFieldValue(FIELD_ALLOW_CREDENTIAL_RESET);
        String templateName = trimOrDefault(configuration.getFieldValue(FIELD_TEMPLATE_NAME), DEFAULT_TEMPLATE);
        String uiTitle = trimOrDefault(configuration.getFieldValue(FIELD_UI_TITLE), "Verificacao com Passkey / WebAuthn");
        String uiSubtitle = trimOrDefault(configuration.getFieldValue(FIELD_UI_SUBTITLE), "Autenticacao FIDO2 segura");
        String uiAccent = trimOrDefault(configuration.getFieldValue(FIELD_UI_ACCENT_COLOR), "#2563eb");

        GenericWebAuthnConfig cfg = GenericWebAuthnConfig.builder()
                .rpId(resolvedRpId)
                .rpName(rpName)
                .allowedOrigins(resolvedOrigins)
                .operationMode(mode)
                .chainedUserAttributeKeys(chainedKeys)
                .usernameNormalization(norm)
                .forwardChainedAttributes(forwardChained)
                .chainedAttributePrefix(chainedPrefix)
                .outputUsernameAttribute(outUserAttr)
                .storageBackend(backend)
                .ldapDatastoreId(ldapId)
                .baseDn(baseDn)
                .ldapUsernameAttribute(ldapUserAttr)
                .ldapCredentialAttribute(ldapCredAttr)
                .jdbcDatastoreId(jdbcId)
                .jdbcTableName(jdbcTable)
                .jdbcAutoCreateTable(jdbcAutoCreate)
                .restBaseUrl(restUrl)
                .restAuthHeaderName(restHeaderName)
                .restAuthHeaderValue(restHeaderVal)
                .restTimeoutSeconds(restTimeout)
                .userVerification(uv)
                .residentKey(rk)
                .allowSelfRegistration(allowSelfReg)
                .allowPasswordless(allowPasswordless)
                .allowCredentialReset(allowReset)
                .templateName(templateName)
                .uiTitle(uiTitle)
                .uiSubtitle(uiSubtitle)
                .uiAccentColor(uiAccent)
                .build();

        WebAuthnCredentialStore store = createStore(cfg);
        this.adapterConfig = cfg;
        this.ceremonyService = new WebAuthnCeremonyService(cfg, store);
    }

    private WebAuthnCredentialStore createStore(GenericWebAuthnConfig cfg) {
        return switch (cfg.getStorageBackend()) {
            case IN_MEMORY -> sharedInMemoryStore;
            case LDAP -> {
                if (cfg.getLdapDatastoreId().isBlank()) {
                    log.warn("StorageBackend=LDAP selected without LDAP Data Store; falling back to IN_MEMORY.");
                    yield sharedInMemoryStore;
                }
                yield new LdapWebAuthnCredentialStore(cfg);
            }
            case JDBC -> {
                if (cfg.getJdbcDatastoreId().isBlank()) {
                    log.warn("StorageBackend=JDBC selected without JDBC Data Store; falling back to IN_MEMORY.");
                    yield sharedInMemoryStore;
                }
                yield new JdbcWebAuthnCredentialStore(cfg);
            }
            case REST_API -> {
                if (cfg.getRestBaseUrl().isBlank()) {
                    log.warn("StorageBackend=REST_API selected without REST Base URL; falling back to IN_MEMORY.");
                    yield sharedInMemoryStore;
                }
                yield new RestWebAuthnCredentialStore(cfg);
            }
        };
    }

    @Override
    public Map<String, Object> getAdapterInfo() {
        return Collections.emptyMap();
    }

    @Override
    public AuthnAdapterResponse lookupAuthN(
            HttpServletRequest req,
            HttpServletResponse resp,
            Map<String, Object> inParameters
    ) throws AuthnAdapterException, IOException {
        AuthnAdapterResponse adapterResponse = new AuthnAdapterResponse();

        String resumePath = (String) inParameters.get(IN_PARAMETER_NAME_RESUME_PATH);
        if (resumePath == null || resumePath.isBlank()) {
            throw new AuthnAdapterException("Missing resumePath in PingFederate request.");
        }

        GenericWebAuthnConfig cfg = this.adapterConfig;
        boolean isPostBack = "POST".equalsIgnoreCase(req.getMethod()) && req.getParameter(PARAM_ACTION) != null;

        String rawChainedUsername = null;
        String lockedUsername = null;
        if (cfg.getOperationMode() != OperationMode.PASSWORDLESS_ONLY) {
            rawChainedUsername = extractChainedUsername(inParameters, cfg.getChainedUserAttributeKeys());
            if (rawChainedUsername != null) {
                lockedUsername = cfg.normalizeUsername(rawChainedUsername);
            }
        }

        if (!isPostBack && cfg.getOperationMode() == OperationMode.MFA_REQUIRED
                && (lockedUsername == null || lockedUsername.isBlank())) {
            log.warn("GenericWebAuthnIdpAdapter in MFA_REQUIRED mode invoked without an authenticated chained user.");
            return failClose(adapterResponse, "A preceding authenticated user is required for WebAuthn MFA.");
        }

        TransactionalStateSupport state = new TransactionalStateSupport(resumePath);

        // Capture and persist chained attributes from upstream adapter on initial invocation
        Map<String, String> chainedAttrs = extractChainedAttributeMap(inParameters);
        if (!chainedAttrs.isEmpty()) {
            state.setAttribute(STATE_CHAINED_ATTRS, chainedAttrs, req, resp);
        }

        if (cfg.getOperationMode() != OperationMode.PASSWORDLESS_ONLY) {
            if (lockedUsername != null) {
                state.setAttribute(STATE_RAW_CHAINED_USER, rawChainedUsername, req, resp);
                state.setAttribute(STATE_LOCKED_USERNAME, lockedUsername, req, resp);
            } else {
                rawChainedUsername = (String) state.getAttribute(STATE_RAW_CHAINED_USER, req, resp);
                lockedUsername = (String) state.getAttribute(STATE_LOCKED_USERNAME, req, resp);
            }
        }

        if (cfg.getOperationMode() == OperationMode.MFA_REQUIRED && (lockedUsername == null || lockedUsername.isBlank())) {
            log.warn("GenericWebAuthnIdpAdapter in MFA_REQUIRED mode invoked without an authenticated chained user.");
            return failClose(adapterResponse, "A preceding authenticated user is required for WebAuthn MFA.");
        }

        if (isPostBack) {
            return handlePostBack(req, resp, resumePath, state, lockedUsername, rawChainedUsername, adapterResponse);
        }

        return initiateStep(req, resp, resumePath, state, lockedUsername, null, adapterResponse);
    }

    private AuthnAdapterResponse handlePostBack(
            HttpServletRequest req,
            HttpServletResponse resp,
            String resumePath,
            TransactionalStateSupport state,
            String lockedUsername,
            String rawChainedUsername,
            AuthnAdapterResponse adapterResponse
    ) throws IOException {
        String expectedCsrf = (String) state.getAttribute(STATE_CSRF_TOKEN, req, resp);
        String submittedCsrf = req.getParameter(PARAM_CSRF);
        if (!SecurityUtils.constantTimeEquals(expectedCsrf, submittedCsrf)) {
            log.warn("CSRF token validation failed in GenericWebAuthnIdpAdapter.");
            return failClose(adapterResponse, "Authentication session expired or invalid CSRF token.");
        }

        String action = req.getParameter(PARAM_ACTION);
        return switch (action) {
            case "cancel" -> {
                clearTransactionState(state, req, resp);
                yield failClose(adapterResponse, "WebAuthn authentication cancelled by user.");
            }
            case "submit_username" -> {
                if (lockedUsername != null) {
                    yield initiateStep(req, resp, resumePath, state, lockedUsername, null, adapterResponse);
                }
                String rawInput = req.getParameter(PARAM_USERNAME);
                String normalized = adapterConfig.normalizeUsername(rawInput);
                if (!SecurityUtils.isValidUsername(normalized)) {
                    yield renderScreen(req, resp, resumePath, state, CEREMONY_IDENTIFY, null, "{}",
                            "Please enter a valid username.", adapterResponse);
                }
                yield initiateStep(req, resp, resumePath, state, normalized, null, adapterResponse);
            }
            case "start_passkey" -> {
                if (lockedUsername != null || !adapterConfig.isAllowPasswordless()) {
                    yield failClose(adapterResponse, "Passwordless Passkey login is not allowed in this flow.");
                }
                AssertionChallenge challenge = ceremonyService.startAssertion(Optional.empty());
                state.setAttribute(STATE_CEREMONY_TYPE, CEREMONY_AUTHENTICATE, req, resp);
                state.setAttribute(STATE_CEREMONY_JSON, challenge.serverRequestJson(), req, resp);
                state.removeAttribute(STATE_ACTIVE_USERNAME, req, resp);
                yield renderScreen(req, resp, resumePath, state, CEREMONY_AUTHENTICATE, null,
                        challenge.clientOptionsJson(), null, adapterResponse);
            }
            case "start_register" -> {
                if (!adapterConfig.isAllowSelfRegistration()) {
                    yield failClose(adapterResponse, "Passkey self-registration is disabled.");
                }
                String targetUser = lockedUsername != null ? lockedUsername
                        : (String) state.getAttribute(STATE_ACTIVE_USERNAME, req, resp);
                if (!SecurityUtils.isValidUsername(targetUser)) {
                    yield renderScreen(req, resp, resumePath, state, CEREMONY_IDENTIFY, null, "{}",
                            "Identify your username before registering a Passkey.", adapterResponse);
                }
                RegistrationChallenge challenge = ceremonyService.startRegistration(targetUser, targetUser);
                state.setAttribute(STATE_CEREMONY_TYPE, CEREMONY_REGISTER, req, resp);
                state.setAttribute(STATE_CEREMONY_JSON, challenge.serverRequestJson(), req, resp);
                state.setAttribute(STATE_ACTIVE_USERNAME, targetUser, req, resp);
                yield renderScreen(req, resp, resumePath, state, CEREMONY_REGISTER, targetUser,
                        challenge.clientOptionsJson(), null, adapterResponse);
            }
            case "clear_credentials" -> {
                if (!adapterConfig.isAllowCredentialReset()) {
                    yield failClose(adapterResponse, "Credential reset is disabled by administrator.");
                }
                String targetUser = lockedUsername != null ? lockedUsername
                        : (String) state.getAttribute(STATE_ACTIVE_USERNAME, req, resp);
                if (!SecurityUtils.isValidUsername(targetUser)) {
                    yield renderScreen(req, resp, resumePath, state, CEREMONY_IDENTIFY, null, "{}",
                            "Identify your username before clearing Passkeys.", adapterResponse);
                }
                ceremonyService.deleteCredentialsForUser(targetUser);
                yield initiateStep(req, resp, resumePath, state, targetUser,
                        "Registered Passkeys cleared. You can register a new key now.", adapterResponse);
            }
            case "finish_register" -> {
                String expectedType = (String) state.getAttribute(STATE_CEREMONY_TYPE, req, resp);
                String requestJson = (String) state.getAttribute(STATE_CEREMONY_JSON, req, resp);
                String activeUser = lockedUsername != null ? lockedUsername
                        : (String) state.getAttribute(STATE_ACTIVE_USERNAME, req, resp);

                if (!CEREMONY_REGISTER.equals(expectedType) || requestJson == null || activeUser == null) {
                    yield failClose(adapterResponse, "Invalid or expired WebAuthn registration ceremony.");
                }
                try {
                    StoredWebAuthnCredential saved = ceremonyService.finishRegistration(
                            activeUser,
                            requestJson,
                            req.getParameter(PARAM_CREDENTIAL_JSON),
                            req.getParameter(PARAM_NICKNAME)
                    );
                    @SuppressWarnings("unchecked")
                    Map<String, String> chainedAttrs = (Map<String, String>) state.getAttribute(STATE_CHAINED_ATTRS, req, resp);
                    clearTransactionState(state, req, resp);
                    yield succeed(adapterResponse, activeUser, rawChainedUsername, saved.getCredentialIdBase64Url(),
                            "webauthn-register", true, chainedAttrs);
                } catch (Exception e) {
                    log.warn("WebAuthn registration failed for user " + activeUser, e);
                    yield initiateStep(req, resp, resumePath, state, activeUser,
                            "Registration failed: " + e.getMessage(), adapterResponse);
                }
            }
            case "finish_assert" -> {
                String expectedType = (String) state.getAttribute(STATE_CEREMONY_TYPE, req, resp);
                String requestJson = (String) state.getAttribute(STATE_CEREMONY_JSON, req, resp);
                if (!CEREMONY_AUTHENTICATE.equals(expectedType) || requestJson == null) {
                    yield failClose(adapterResponse, "Invalid or expired WebAuthn authentication ceremony.");
                }
                try {
                    VerifiedAuthnResult result = ceremonyService.finishAssertion(
                            requestJson,
                            req.getParameter(PARAM_CREDENTIAL_JSON)
                    );
                    if (lockedUsername != null && !lockedUsername.equals(result.username())) {
                        log.warn("Passkey user mismatch: expected=" + lockedUsername + ", actual=" + result.username());
                        yield failClose(adapterResponse, "Passkey does not belong to the authenticated user.");
                    }
                    @SuppressWarnings("unchecked")
                    Map<String, String> chainedAttrs = (Map<String, String>) state.getAttribute(STATE_CHAINED_ATTRS, req, resp);
                    clearTransactionState(state, req, resp);
                    yield succeed(adapterResponse, result.username(), rawChainedUsername, result.credentialIdBase64Url(),
                            "webauthn", result.userVerified(), chainedAttrs);
                } catch (Exception e) {
                    log.warn("WebAuthn assertion failed.", e);
                    String activeUser = lockedUsername != null ? lockedUsername
                            : (String) state.getAttribute(STATE_ACTIVE_USERNAME, req, resp);
                    yield initiateStep(req, resp, resumePath, state, activeUser,
                            "Authentication failed: " + e.getMessage(), adapterResponse);
                }
            }
            default -> failClose(adapterResponse, "Unsupported WebAuthn action.");
        };
    }

    private AuthnAdapterResponse initiateStep(
            HttpServletRequest req,
            HttpServletResponse resp,
            String resumePath,
            TransactionalStateSupport state,
            String username,
            String bannerMessage,
            AuthnAdapterResponse adapterResponse
    ) throws IOException {
        if (username != null && !username.isBlank()) {
            state.setAttribute(STATE_ACTIVE_USERNAME, username, req, resp);
            List<StoredWebAuthnCredential> credentials = ceremonyService.getCredentialsForUser(username);
            if (!credentials.isEmpty()) {
                AssertionChallenge challenge = ceremonyService.startAssertion(Optional.of(username));
                state.setAttribute(STATE_CEREMONY_TYPE, CEREMONY_AUTHENTICATE, req, resp);
                state.setAttribute(STATE_CEREMONY_JSON, challenge.serverRequestJson(), req, resp);
                return renderScreen(req, resp, resumePath, state, CEREMONY_AUTHENTICATE, username,
                        challenge.clientOptionsJson(), bannerMessage, adapterResponse);
            }
            if (adapterConfig.isAllowSelfRegistration()) {
                RegistrationChallenge challenge = ceremonyService.startRegistration(username, username);
                state.setAttribute(STATE_CEREMONY_TYPE, CEREMONY_REGISTER, req, resp);
                state.setAttribute(STATE_CEREMONY_JSON, challenge.serverRequestJson(), req, resp);
                return renderScreen(req, resp, resumePath, state, CEREMONY_REGISTER, username,
                        challenge.clientOptionsJson(), bannerMessage, adapterResponse);
            }
            return failClose(adapterResponse, "User has no registered Passkeys and self-registration is disabled.");
        }

        state.setAttribute(STATE_CEREMONY_TYPE, CEREMONY_IDENTIFY, req, resp);
        state.removeAttribute(STATE_CEREMONY_JSON, req, resp);
        return renderScreen(req, resp, resumePath, state, CEREMONY_IDENTIFY, null, "{}", bannerMessage, adapterResponse);
    }

    private AuthnAdapterResponse renderScreen(
            HttpServletRequest req,
            HttpServletResponse resp,
            String resumePath,
            TransactionalStateSupport state,
            String mode,
            String username,
            String webauthnOptionsJson,
            String errorMessage,
            AuthnAdapterResponse adapterResponse
    ) throws IOException {
        String csrfToken = SecurityUtils.generateRandomToken(32);
        state.setAttribute(STATE_CSRF_TOKEN, csrfToken, req, resp);

        String cspNonce = SecurityUtils.generateRandomToken(24);
        SecurityUtils.applySecurityHeaders(resp, cspNonce);

        boolean userHasCreds = username != null && !ceremonyService.getCredentialsForUser(username).isEmpty();
        boolean isLockedUser = state.getAttribute(STATE_LOCKED_USERNAME, req, resp) != null;

        Map<String, Object> templateParams = new HashMap<>();
        templateParams.put("resumePath", resumePath);
        templateParams.put("csrfToken", csrfToken);
        templateParams.put("cspNonce", cspNonce);
        templateParams.put("mode", mode);
        templateParams.put("username", username != null ? username : "");
        templateParams.put("lockedUser", isLockedUser);
        templateParams.put("rpName", adapterConfig.getRpName());
        templateParams.put("uiTitle", adapterConfig.getUiTitle());
        templateParams.put("uiSubtitle", adapterConfig.getUiSubtitle());
        templateParams.put("uiAccentColor", adapterConfig.getUiAccentColor());
        templateParams.put("allowSelfRegistration", adapterConfig.isAllowSelfRegistration());
        templateParams.put("allowPasswordless", adapterConfig.isAllowPasswordless() && !isLockedUser);
        templateParams.put("allowCredentialReset", adapterConfig.isAllowCredentialReset() && userHasCreds);
        templateParams.put("webauthnOptionsJson", SecurityUtils.escapeJsonForScriptTag(webauthnOptionsJson));
        templateParams.put("errorMessage", errorMessage != null ? errorMessage : "");
        try {
            templateParams.put("languagePackMessages",
                    new LanguagePackMessages("generic-webauthn-messages", LocaleUtil.getUserLocale(req)));
        } catch (Throwable ignored) {
            // Outside PingFederate runtime
        }

        try {
            TemplateRendererUtil.render(req, resp, adapterConfig.getTemplateName(), templateParams);
        } catch (TemplateRendererUtilException e) {
            throw new IOException("Failed to render Velocity template: " + adapterConfig.getTemplateName(), e);
        }

        adapterResponse.setAuthnStatus(AUTHN_STATUS.IN_PROGRESS);
        return adapterResponse;
    }

    private AuthnAdapterResponse succeed(
            AuthnAdapterResponse adapterResponse,
            String username,
            String rawChainedUsername,
            String credentialId,
            String authnMethod,
            boolean userVerified,
            Map<String, String> chainedAttrs
    ) {
        Map<String, Object> attrs = new LinkedHashMap<>();
        if (adapterConfig.isForwardChainedAttributes() && chainedAttrs != null) {
            String prefix = adapterConfig.getChainedAttributePrefix();
            for (Map.Entry<String, String> entry : chainedAttrs.entrySet()) {
                attrs.put(prefix + entry.getKey(), entry.getValue());
            }
        }
        attrs.put(adapterConfig.getOutputUsernameAttribute(), username);
        if (rawChainedUsername != null && !rawChainedUsername.isBlank()) {
            attrs.put(ATTR_RAW_CHAINED_USERNAME, rawChainedUsername);
        }
        attrs.put(ATTR_CREDENTIAL_ID, credentialId);
        attrs.put(ATTR_AUTHN_METHOD, authnMethod);
        attrs.put(ATTR_USER_VERIFIED, Boolean.toString(userVerified));
        attrs.put(ATTR_STORAGE_BACKEND, adapterConfig.getStorageBackend().name());

        adapterResponse.setAttributeMap(attrs);
        adapterResponse.setUsername(username);
        adapterResponse.setAuthnStatus(AUTHN_STATUS.SUCCESS);
        return adapterResponse;
    }

    private AuthnAdapterResponse failClose(AuthnAdapterResponse adapterResponse, String message) {
        adapterResponse.setAuthnStatus(AUTHN_STATUS.FAILURE);
        adapterResponse.setErrorMessage(message);
        return adapterResponse;
    }

    private void clearTransactionState(TransactionalStateSupport state, HttpServletRequest req, HttpServletResponse resp) {
        state.removeAttribute(STATE_CSRF_TOKEN, req, resp);
        state.removeAttribute(STATE_CEREMONY_TYPE, req, resp);
        state.removeAttribute(STATE_CEREMONY_JSON, req, resp);
        state.removeAttribute(STATE_ACTIVE_USERNAME, req, resp);
        state.removeAttribute(STATE_LOCKED_USERNAME, req, resp);
        state.removeAttribute(STATE_RAW_CHAINED_USER, req, resp);
        state.removeAttribute(STATE_CHAINED_ATTRS, req, resp);
    }

    static String extractChainedUsername(Map<String, Object> inParameters, List<String> candidateKeys) {
        Object directUser = inParameters.get(IN_PARAMETER_NAME_USERID);
        if (directUser instanceof String s && !s.isBlank()) {
            return s.trim();
        }
        Object chainedObj = inParameters.get(IN_PARAMETER_NAME_CHAINED_ATTRIBUTES);
        if (chainedObj instanceof AttributeMap attrMap) {
            for (String key : candidateKeys) {
                String val = attrMap.getSingleValue(key);
                if (val != null && !val.isBlank()) {
                    return val.trim();
                }
            }
        } else if (chainedObj instanceof Map<?, ?> rawMap) {
            for (String key : candidateKeys) {
                Object val = rawMap.get(key);
                if (val instanceof String s && !s.isBlank()) {
                    return s.trim();
                }
            }
        }
        return null;
    }

    static Map<String, String> extractChainedAttributeMap(Map<String, Object> inParameters) {
        Object chainedObj = inParameters.get(IN_PARAMETER_NAME_CHAINED_ATTRIBUTES);
        Map<String, String> result = new LinkedHashMap<>();
        if (chainedObj instanceof AttributeMap attrMap) {
            for (String key : attrMap.keySet()) {
                AttributeValue av = attrMap.get(key);
                if (av != null && av.getValue() != null) {
                    result.put(key, av.getValue());
                }
            }
        } else if (chainedObj instanceof Map<?, ?> rawMap) {
            for (Map.Entry<?, ?> entry : rawMap.entrySet()) {
                if (entry.getKey() instanceof String k && entry.getValue() != null) {
                    result.put(k, entry.getValue().toString());
                }
            }
        }
        return result;
    }

    @Override
    @Deprecated
    @SuppressWarnings("rawtypes")
    public Map lookupAuthN(
            HttpServletRequest req,
            HttpServletResponse resp,
            String partnerSpEntityId,
            AuthnPolicy authnPolicy,
            String resumePath
    ) throws AuthnAdapterException, IOException {
        Map<String, Object> params = new HashMap<>();
        params.put(IN_PARAMETER_NAME_RESUME_PATH, resumePath);
        params.put(IN_PARAMETER_NAME_PARTNER_ENTITYID, partnerSpEntityId);
        params.put(IN_PARAMETER_NAME_AUTHN_POLICY, authnPolicy);
        AuthnAdapterResponse result = lookupAuthN(req, resp, params);
        return result.getAuthnStatus() == AUTHN_STATUS.SUCCESS ? result.getAttributeMap() : null;
    }

    @Override
    public boolean logoutAuthN(
            Map authnIdentifiers,
            HttpServletRequest req,
            HttpServletResponse resp,
            String resumePath
    ) {
        return true;
    }

    static String resolveRpId(String rawRpId) {
        if (!"auto".equalsIgnoreCase(rawRpId)) {
            return rawRpId;
        }
        try {
            String baseUrl = BaseUrlAccessor.getCurrentBaseUrl();
            if (baseUrl != null && !baseUrl.isBlank()) {
                String host = URI.create(baseUrl.trim()).getHost();
                if (host != null && !host.isBlank()) {
                    return host;
                }
            }
        } catch (Throwable ignored) {
            // Outside PingFederate runtime (e.g. unit tests)
        }
        return "localhost";
    }

    static Set<String> resolveAllowedOrigins(String rawOrigins, String resolvedRpId) {
        if (!"auto".equalsIgnoreCase(rawOrigins)) {
            Set<String> origins = Arrays.stream(rawOrigins.split(","))
                    .map(String::trim)
                    .filter(s -> !s.isEmpty())
                    .collect(Collectors.toCollection(LinkedHashSet::new));
            if (!origins.isEmpty()) {
                return origins;
            }
        }
        try {
            String baseUrl = BaseUrlAccessor.getCurrentBaseUrl();
            if (baseUrl != null && !baseUrl.isBlank()) {
                URI uri = URI.create(baseUrl.trim());
                String origin = uri.getScheme() + "://" + uri.getAuthority();
                return Set.of(origin);
            }
        } catch (Throwable ignored) {
            // Outside PingFederate runtime
        }
        return Set.of("https://" + resolvedRpId);
    }

    private static List<String> parseCsvList(String raw) {
        return Arrays.stream(raw.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();
    }

    private static String trimOrDefault(String value, String fallback) {
        return (value == null || value.isBlank()) ? fallback : value.trim();
    }

    private static int parseIntOrDefault(String raw, int fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static <E extends Enum<E>> E parseEnum(Class<E> type, String raw, E fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return Enum.valueOf(type, raw.trim());
        } catch (IllegalArgumentException e) {
            return fallback;
        }
    }
}
