# PingFederate Generic WebAuthn / FIDO2 IdP Adapter

Adapter IdP (`IdpAuthenticationAdapterV2`) genérico, configurável e independente de fornecedor para **PingFederate**, projetado para operar em conjunto com **qualquer outro adapter** em uma **Authentication Policy** (HTML Form, Identifier First, Kerberos, X.509, OIDC, SAML IdP, PingID ou adapters customizados).

---

## 1. Ciclo de Vida e Funcionamento

O adapter segue o ciclo transacional do PingFederate (`IdpAuthenticationAdapterV2`) integrado às cerimônias WebAuthn/FIDO2 (via biblioteca Yubico `webauthn-server-core`) e à API WebAuthn do navegador (`navigator.credentials`):

```mermaid
flowchart TD
    A["1. configure(): inicializa Config, Store (Memory/LDAP/JDBC/REST) e WebAuthnCeremonyService"] --> B["2. lookupAuthN(): verifica resumePath, extrai usuário encadeado e atributos"]
    B --> C{"Modo MFA_REQUIRED sem usuário?"}
    C -- Sim --> F["failClose(): AUTHN_STATUS.FAILURE"]
    C -- Não --> D{"Usuário identificado?"}
    D -- Não --> E["renderScreen(identify): formulário de usuário / Passkey passwordless"]
    D -- Sim --> G{"Usuário já possui credenciais no Store?"}
    G -- Sim --> H["startAssertion() -> renderScreen(authenticate)"]
    G -- "Não + Self-Registration ativo" --> I["startRegistration() -> renderScreen(register)"]
    G -- "Não + Self-Registration inativo" --> F
    E --> J["Browser (generic-webauthn.js) / POST handlePostBack()"]
    H --> J
    I --> J
    J --> K{"Valida CSRF + ação"}
    K -- "finish_register" --> L["finishRegistration(): valida atestação e salva no Store"]
    K -- "finish_assert" --> M["finishAssertion(): valida assinatura, checa usuário e atualiza signatureCount"]
    K -- "cancel / erro" --> F
    L --> N["clearTransactionState() -> succeed(): AUTHN_STATUS.SUCCESS"]
    M --> N
```

### Etapas detalhadas

1. **Inicialização (`GenericWebAuthnIdpAdapter.configure`)**
   - Lê as configurações da console administrativa do PingFederate, resolve `rpId` e `Allowed Origins` (derivando automaticamente da Base URL quando configurado como `auto`) e instancia o backend de persistência (`IN_MEMORY`, `LDAP`, `JDBC` ou `REST_API`) junto ao `WebAuthnCeremonyService`.

2. **Entrada e Encadeamento (`lookupAuthN`)**
   - Valida a presença de `resumePath` e, exceto no modo `PASSWORDLESS_ONLY`, extrai o usuário autenticado por um adapter anterior (`extractChainedUsername`) aplicando a normalização configurada (`normalizeUsername`).
   - Em `MFA_REQUIRED`, encerra com falha (`AUTHN_STATUS.FAILURE`) caso nenhum usuário encadeado esteja presente.
   - Armazena no `TransactionalStateSupport` os atributos encadeados para encaminhamento futuro na saída.

3. **Seleção da Cerimônia (`initiateStep` e `renderScreen`)**
   - Consulta as credenciais do usuário no `WebAuthnCredentialStore`:
     - **Já possui Passkey**: inicia um desafio de autenticação (`startAssertion`) e renderiza a tela no modo `authenticate`.
     - **Sem Passkey e autorregistro habilitado**: inicia um desafio de cadastro (`startRegistration`) e renderiza a tela no modo `register`.
     - **Sem usuário identificado**: exibe a tela no modo `identify` para entrada de usuário ou login passwordless (`start_passkey`), se permitido.
   - Gera um token **CSRF** por renderização, aplica cabeçalhos HTTP de segurança com **CSP nonce** (`SecurityUtils.applySecurityHeaders`) e retorna `AUTHN_STATUS.IN_PROGRESS`.

4. **Execução no Navegador (`generic-webauthn.js`)**
   - Converte os campos Base64 URL (`challenge`, `user.id`, `excludeCredentials`, `allowCredentials`) para `ArrayBuffer`.
   - Executa `navigator.credentials.create()` (registro) ou `navigator.credentials.get()` (autenticação), serializa a resposta em JSON e envia o formulário via `POST` para o `resumePath`.

5. **Validação no Servidor (`handlePostBack`)**
   - Valida o token CSRF em tempo constante (`SecurityUtils.constantTimeEquals`) e despacha conforme `pf.webauthn.action` (`submit_username`, `start_passkey`, `start_register`, `clear_credentials`, `finish_register`, `finish_assert` ou `cancel`).
   - No `finish_register`, valida a atestação criptográfica e grava a nova `StoredWebAuthnCredential` no repositório configurado.
   - No `finish_assert`, valida a assinatura, garante que a credencial pertence ao usuário encadeado (quando houver) e atualiza o contador de assinaturas (`updateSignatureCount`) para mitigação de clonagem.

6. **Finalização (`succeed` / `failClose`)**
   - Limpa o estado transacional (`clearTransactionState`).
   - Em caso de sucesso, retorna `AUTHN_STATUS.SUCCESS` com o contrato de atributos (`username`, `rawChainedUsername`, `credentialId`, `authnMethod`, `userVerified`, `storageBackend` e, opcionalmente, os atributos repassados do adapter anterior).

---

## 2. Build

Pré-requisitos: **JDK 17+** e **Apache Maven 3.8+**.

```bash
mvn clean test package
```

O fat-JAR isolado (shaded) é gerado em:
`target/pingfederate-generic-webauthn-adapter-1.0.0.jar`

---

## 3. Instalação no PingFederate

Copie os arquivos abaixo para todos os nós (**Admin** e **Engine**) do PingFederate e reinicie o serviço/pods:

| Origem no projeto | Destino no `<PF_HOME>` |
| :--- | :--- |
| `target/pingfederate-generic-webauthn-adapter-1.0.0.jar` | `server/default/deploy/` |
| `src/main/resources/template/generic-webauthn.authn.template.html` | `server/default/conf/template/` |
| `src/main/resources/template/assets/css/generic-webauthn.css` | `server/default/conf/template/assets/css/` |
| `src/main/resources/template/assets/scripts/generic-webauthn.js` | `server/default/conf/template/assets/scripts/` |
| `src/main/resources/language-packs/generic-webauthn-messages.properties` | `server/default/conf/language-packs/` |

> **Ambiente Kubernetes (Helm/PingDevOps):** copie também para `/opt/in/instance/server/default/...` além de `/opt/out/instance/server/default/...` para manter os arquivos após reinicializações.

---

## 4. Configuração do Adapter na Console Admin

Acesse **Authentication $\rightarrow$ Integration $\rightarrow$ IdP Adapters $\rightarrow$ Create New Instance** e selecione **`Generic WebAuthn / FIDO2 IdP Adapter`**.

### 4.1 Relying Party (FIDO2)
- **Relying Party ID (`rpId`)**: domínio efetivo acessado pelo navegador (ex.: `pf-engine.local` ou `sso.empresa.com`). Use `auto` para derivar automaticamente da **Base URL** do PingFederate.
- **Relying Party Name**: nome exibido pelo autenticador/navegador (ex.: `PingFederate`).
- **Allowed Origins**: origens HTTPS permitidas separadas por vírgula (ex.: `https://pf-engine.local`). Use `auto` para derivar automaticamente da **Base URL**.

### 4.2 Encadeamento e Interoperabilidade (Qualquer Adapter)
- **Operation Mode**:
  - `MFA_OR_STANDALONE`: usa o usuário autenticado pelo adapter anterior quando presente; caso contrário permite login standalone/passwordless.
  - `MFA_REQUIRED`: exige obrigatoriamente um usuário vindo de um adapter anterior (falha se invocado sem usuário encadeado).
  - `PASSWORDLESS_ONLY`: ignora usuário encadeado e opera direto com Passkey / usuário digitado.
- **Chained User ID Attribute Keys**: lista separada por vírgula em ordem de prioridade para localizar o ID do usuário nos atributos do adapter anterior. Padrão:
  `username, subject, uid, mail, email, sAMAccountName, userPrincipalName, sub, SAML_SUBJECT`
- **Username Normalization**: normalização aplicada antes de consultar/gravar credenciais:
  - `NONE`
  - `LOWERCASE`
  - `STRIP_DOMAIN_PREFIX` (`CORP\usuario` $\rightarrow$ `usuario`)
  - `STRIP_EMAIL_DOMAIN` (`usuario@corp.com` $\rightarrow$ `usuario`)
  - `LOWERCASE_AND_STRIP_DOMAIN`
- **Forward Upstream Chained Attributes**: quando marcado (`true`), preserva e repassa todos os atributos recebidos do adapter anterior para o contrato de saída deste adapter.
- **Forwarded Attribute Prefix**: prefixo opcional para os atributos repassados (deixe vazio para manter os nomes originais).
- **Output Username Attribute Name**: nome do atributo de saída com o usuário autenticado (padrão: `username`).

### 4.3 Persistência de Credenciais (`Credential Storage Backend`)
Escolha o backend em **Credential Storage Backend**:

- **`IN_MEMORY`**: armazena na JVM (ideal apenas para laboratório/testes).
- **`LDAP`** (PingDirectory / Active Directory / OpenLDAP):
  - **LDAP Data Store**: selecione o Data Store LDAP configurado no PingFederate.
  - **LDAP Base DN**: ex.: `ou=people,dc=example,dc=com`.
  - **LDAP Username Attribute**: atributo identificador do usuário (ex.: `uid`, `sAMAccountName`, `mail`).
  - **LDAP Credential Attribute**: atributo multivalorado para gravar as Passkeys (ex.: `carLicense` ou `labeledURI`).
- **`JDBC`** (PostgreSQL, MySQL, Oracle, SQL Server):
  - **JDBC Data Store**: selecione o Data Store JDBC configurado no PingFederate.
  - **JDBC Table Name**: nome da tabela (padrão: `pf_webauthn_credentials`).
  - **JDBC Auto-Create Table**: cria a tabela automaticamente na primeira conexão caso não exista.
- **`REST_API`**:
  - **REST Store Base URL**: URL base do serviço HTTP/HTTPS JSON (ex.: `https://webauthn-store.internal/api`).
  - **REST Auth Header Name / Value**: header opcional de autenticação (ex.: `Authorization` / `Bearer <token>`).
  - **REST Timeout (Seconds)**: timeout HTTP em segundos (1 a 60).

  Endpoints esperados pela integração `REST_API`:
  - `GET /credentials?username={u}` $\rightarrow$ array JSON de `StoredWebAuthnCredential`
  - `POST /credentials` $\rightarrow$ recebe `StoredWebAuthnCredential` JSON
  - `PATCH /credentials/{credentialId}` $\rightarrow$ recebe `{"username", "signatureCount", "lastUsedAt"}`
  - `DELETE /credentials?username={u}` $\rightarrow$ remove credenciais do usuário
  - `GET /users/by-handle/{userHandle}` $\rightarrow$ retorna `{"username": "..."}`
  - `GET /credentials/lookup?credentialId={id}&userHandle={h}` $\rightarrow$ retorna objeto/array `StoredWebAuthnCredential`

### 4.4 FIDO2 e Personalização da Tela
- **User Verification Requirement**: `PREFERRED`, `REQUIRED` ou `DISCOURAGED`.
- **Passkey / Resident Key Requirement**: `PREFERRED`, `REQUIRED` ou `DISCOURAGED`.
- **Allow Self-Registration on First Login**: permite registrar Passkey quando o usuário ainda não possui chave cadastrada.
- **Allow Passwordless Passkey Login**: exibe opção de login sem digitar usuário quando não há usuário encadeado.
- **Allow Clear Passkeys Button**: exibe botão para limpar Passkeys cadastradas.
- **HTML Template Name**: padrão `generic-webauthn.authn.template.html` (segue o layout padrão `assets/css/main.css` do PingFederate).
- **UI Title / UI Subtitle**: sobrescreve título e subtítulo exibidos na tela quando preenchidos.

### 4.5 Extended Contract (Opcional)
Como o adapter suporta `Extended Contract`, caso queira repassar atributos do adapter anterior (ex.: `mail`, `givenName`, `memberOf`) diretamente no mapeamento da Policy:
1. Em **Extended Contract**, adicione os mesmos nomes de atributo emitidos pelo adapter anterior (ex.: `mail`).
2. Em **Adapter Contract Fulfillment**, mapeie `mail` $\rightarrow$ Source: `Adapter`, Value: `mail`.

---

## 5. Como Conectar em uma Authentication Policy

Exemplo encadeando **HTML Form Adapter (PingDirectory)** $\rightarrow$ **Generic WebAuthn Adapter (PingDirectory)**:

1. Crie/selecione um **Password Credential Validator (PCV)** LDAP apontando para o **PingDirectory** (ex.: `pingdirectory`).
2. Crie um adapter de login padrão (`HTML Form IdP Adapter`) usando esse PCV e expondo `username` (e atributos extras como `mail`).
3. Em **Authentication $\rightarrow$ Policies $\rightarrow$ Policies**, adicione uma nova árvore:
   - **Nó raiz**: `HTML Form Login (PingDirectory)`
   - **Fail**: `Done`
   - **Success**: selecione o adapter **`Generic WebAuthn FIDO2 (PingDirectory)`**
     - Clique em **Options** no nó do WebAuthn:
       - **Incoming User ID**: Source = `HTML Form Login (PingDirectory)`, Attribute = `username`
       - Marque **User ID Authenticated** (`true`)
     - **Fail**: `Done`
     - **Success**: mapeie para o seu **Authentication Policy Contract** (ex.: `subject` = `GenericWebAuthnPD.username`, `mail` = `GenericWebAuthnPD.mail`).
4. Salve a política e execute **System $\rightarrow$ Server $\rightarrow$ Cluster Management $\rightarrow$ Replicate Configuration**.

---

## 6. Exemplo de Criação via Admin REST API

```bash
curl -k -u "Administrator:<SENHA>" \
  -H "X-XSRF-Header: PingFederate" \
  -H "Content-Type: application/json" \
  -X POST "https://pf-admin.local/pf-admin-api/v1/idp/adapters" \
  -d '{
    "id": "GenericWebAuthnPD",
    "name": "Generic WebAuthn FIDO2 (PingDirectory)",
    "pluginDescriptorRef": {
      "id": "io.pingfederate.genericwebauthn.adapter.GenericWebAuthnIdpAdapter"
    },
    "configuration": {
      "tables": [],
      "fields": [
        {"name": "Relying Party ID (rpId)", "value": "pf-engine.local"},
        {"name": "Relying Party Name", "value": "PingFederate"},
        {"name": "Allowed Origins", "value": "https://pf-engine.local"},
        {"name": "Operation Mode", "value": "MFA_OR_STANDALONE"},
        {"name": "Chained User ID Attribute Keys", "value": "username, subject, uid, mail, email, sAMAccountName, userPrincipalName, sub, SAML_SUBJECT"},
        {"name": "Username Normalization", "value": "NONE"},
        {"name": "Forward Upstream Chained Attributes", "value": "true"},
        {"name": "Output Username Attribute Name", "value": "username"},
        {"name": "Credential Storage Backend", "value": "LDAP"},
        {"name": "LDAP Data Store", "value": "LDAP-D803C87FAB2ADFB4B0A947B64BA6F0C6093A5CA3"},
        {"name": "LDAP Base DN", "value": "ou=people,dc=example,dc=com"},
        {"name": "LDAP Username Attribute", "value": "uid"},
        {"name": "LDAP Credential Attribute", "value": "carLicense"},
        {"name": "HTML Template Name", "value": "generic-webauthn.authn.template.html"}
      ]
    },
    "attributeContract": {
      "coreAttributes": [
        {"name": "username", "masked": false, "pseudonym": true},
        {"name": "rawChainedUsername", "masked": false, "pseudonym": false},
        {"name": "credentialId", "masked": false, "pseudonym": false},
        {"name": "authnMethod", "masked": false, "pseudonym": false},
        {"name": "userVerified", "masked": false, "pseudonym": false},
        {"name": "storageBackend", "masked": false, "pseudonym": false}
      ],
      "extendedAttributes": [
        {"name": "mail", "masked": false, "pseudonym": false}
      ]
    },
    "attributeMapping": {
      "attributeSources": [],
      "attributeContractFulfillment": {
        "username": {"source": {"type": "ADAPTER"}, "value": "username"},
        "rawChainedUsername": {"source": {"type": "ADAPTER"}, "value": "rawChainedUsername"},
        "credentialId": {"source": {"type": "ADAPTER"}, "value": "credentialId"},
        "authnMethod": {"source": {"type": "ADAPTER"}, "value": "authnMethod"},
        "userVerified": {"source": {"type": "ADAPTER"}, "value": "userVerified"},
        "storageBackend": {"source": {"type": "ADAPTER"}, "value": "storageBackend"},
        "mail": {"source": {"type": "ADAPTER"}, "value": "mail"}
      }
    }
  }'
```

---

## 7. Troubleshooting Rápido

- **Erro de origem / `rpId` inválido no navegador**: confirme que a URL acessada corresponde exatamente ao `rpId` e a uma entrada em `Allowed Origins` (ex.: `https://pf-engine.local`).
- **Usuário não encontrado ao encadear**: verifique qual chave o adapter anterior emite e inclua-a em `Chained User ID Attribute Keys`, ou ajuste `Username Normalization` (ex.: `STRIP_DOMAIN_PREFIX` para Kerberos `CORP\user`).
- **Nó Engine não reflete mudanças**: execute **Replicate Configuration** na Console Admin (ou `POST /pf-admin-api/v1/cluster/replicate`).
