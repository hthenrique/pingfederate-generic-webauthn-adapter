package io.pingfederate.genericwebauthn.store;

import com.pingidentity.access.DataSourceAccessor;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import com.yubico.webauthn.data.PublicKeyCredentialType;
import com.yubico.webauthn.data.exception.Base64UrlException;
import io.pingfederate.genericwebauthn.config.GenericWebAuthnConfig;
import io.pingfederate.genericwebauthn.model.StoredWebAuthnCredential;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * JDBC-backed {@link WebAuthnCredentialStore} using PingFederate's configured JDBC Data Store.
 * Uses parameterized SQL queries and supports optional automatic table creation.
 */
public class JdbcWebAuthnCredentialStore implements WebAuthnCredentialStore {

    private static final Log log = LogFactory.getLog(JdbcWebAuthnCredentialStore.class);

    @FunctionalInterface
    public interface ConnectionSupplier {
        /**
         * Obtém uma conexão JDBC pronta para uso.
         *
         * @return instância de {@link Connection}.
         * @throws Exception caso ocorra erro ao abrir ou obter a conexão.
         */
        Connection getConnection() throws Exception;
    }

    private final GenericWebAuthnConfig config;
    private final ConnectionSupplier connectionSupplier;
    private final String tableName;
    private volatile boolean schemaInitialized;

    /**
     * Inicializa o repositório JDBC utilizando o {@link DataSourceAccessor} padrão do PingFederate.
     *
     * @param config configuração do adaptador contendo o ID do datastore JDBC e o nome da tabela.
     */
    public JdbcWebAuthnCredentialStore(GenericWebAuthnConfig config) {
        this(config, () -> new DataSourceAccessor().getConnection(config.getJdbcDatastoreId()));
    }

    /**
     * Inicializa o repositório JDBC com um fornecedor de conexões customizado (útil para testes).
     *
     * @param config             configuração do adaptador WebAuthn.
     * @param connectionSupplier função responsável por fornecer conexões JDBC.
     */
    public JdbcWebAuthnCredentialStore(GenericWebAuthnConfig config, ConnectionSupplier connectionSupplier) {
        this.config = config;
        this.connectionSupplier = connectionSupplier;
        this.tableName = config.getJdbcTableName();
    }

    /**
     * Abre uma conexão JDBC e garante a criação da tabela caso a opção automática esteja habilitada.
     *
     * @return conexão JDBC aberta.
     * @throws Exception se falhar ao obter a conexão ou inicializar o esquema.
     */
    private Connection openConnection() throws Exception {
        Connection conn = connectionSupplier.getConnection();
        if (config.isJdbcAutoCreateTable() && !schemaInitialized) {
            ensureTableExists(conn);
            schemaInitialized = true;
        }
        return conn;
    }

    /**
     * Cria a tabela de credenciais WebAuthn no banco de dados caso ela ainda não exista.
     *
     * @param conn conexão JDBC ativa utilizada para executar o comando DDL.
     * @throws SQLException se ocorrer erro na execução da instrução SQL.
     */
    private synchronized void ensureTableExists(Connection conn) throws SQLException {
        String ddl = "CREATE TABLE IF NOT EXISTS " + tableName + " ("
                + "credential_id VARCHAR(512) PRIMARY KEY, "
                + "username VARCHAR(256) NOT NULL, "
                + "user_handle VARCHAR(256) NOT NULL, "
                + "public_key_cose TEXT NOT NULL, "
                + "signature_count BIGINT NOT NULL, "
                + "nickname VARCHAR(128) NOT NULL, "
                + "created_at_epoch BIGINT NOT NULL, "
                + "last_used_at_epoch BIGINT NOT NULL"
                + ")";
        try (Statement st = conn.createStatement()) {
            st.execute(ddl);
        }
    }

    /**
     * Consulta no banco JDBC todas as credenciais registradas para o usuário informado.
     *
     * @param username nome de usuário normalizado.
     * @return lista de credenciais encontradas para o usuário.
     * @throws IllegalStateException se ocorrer erro de leitura no banco de dados.
     */
    @Override
    public List<StoredWebAuthnCredential> findByUsername(String username) {
        if (username == null || username.isBlank()) {
            return Collections.emptyList();
        }
        String sql = "SELECT credential_id, username, user_handle, public_key_cose, signature_count, nickname, created_at_epoch, last_used_at_epoch "
                + "FROM " + tableName + " WHERE username = ?";
        List<StoredWebAuthnCredential> results = new ArrayList<>();
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, username);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    results.add(mapRow(rs));
                }
            }
            return results;
        } catch (Exception e) {
            log.error("JDBC findByUsername failed.", e);
            throw new IllegalStateException("JDBC read failed.", e);
        }
    }

    /**
     * Persiste uma credencial WebAuthn no banco JDBC, substituindo qualquer registro anterior com o mesmo ID.
     *
     * @param credential credencial {@link StoredWebAuthnCredential} a ser salva.
     * @throws IllegalStateException se ocorrer erro de escrita no banco de dados.
     */
    @Override
    public void saveCredential(StoredWebAuthnCredential credential) {
        String deleteSql = "DELETE FROM " + tableName + " WHERE credential_id = ?";
        String insertSql = "INSERT INTO " + tableName
                + " (credential_id, username, user_handle, public_key_cose, signature_count, nickname, created_at_epoch, last_used_at_epoch) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
        try (Connection conn = openConnection()) {
            try (PreparedStatement del = conn.prepareStatement(deleteSql)) {
                del.setString(1, credential.getCredentialIdBase64Url());
                del.executeUpdate();
            }
            try (PreparedStatement ins = conn.prepareStatement(insertSql)) {
                ins.setString(1, credential.getCredentialIdBase64Url());
                ins.setString(2, credential.getUsername());
                ins.setString(3, credential.getUserHandleBase64Url());
                ins.setString(4, credential.getPublicKeyCoseBase64Url());
                ins.setLong(5, credential.getSignatureCount());
                ins.setString(6, credential.getNickname());
                ins.setLong(7, credential.getCreatedAt().toEpochMilli());
                ins.setLong(8, credential.getLastUsedAt().toEpochMilli());
                ins.executeUpdate();
            }
        } catch (Exception e) {
            log.error("JDBC saveCredential failed.", e);
            throw new IllegalStateException("JDBC write failed.", e);
        }
    }

    /**
     * Atualiza o contador de assinaturas e o timestamp de último uso da credencial na tabela JDBC.
     *
     * @param username              nome de usuário proprietário da credencial.
     * @param credentialIdBase64Url identificador da credencial em Base64 URL.
     * @param newCount              novo valor do contador de assinaturas.
     * @param usedAt                instante da utilização (usa o instante atual se nulo).
     * @throws IllegalStateException se ocorrer erro ao atualizar o registro no banco.
     */
    @Override
    public void updateSignatureCount(String username, String credentialIdBase64Url, long newCount, Instant usedAt) {
        String sql = "UPDATE " + tableName + " SET signature_count = ?, last_used_at_epoch = ? WHERE credential_id = ? AND username = ?";
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, newCount);
            ps.setLong(2, (usedAt != null ? usedAt : Instant.now()).toEpochMilli());
            ps.setString(3, credentialIdBase64Url);
            ps.setString(4, username);
            ps.executeUpdate();
        } catch (Exception e) {
            log.error("JDBC updateSignatureCount failed.", e);
            throw new IllegalStateException("JDBC update failed.", e);
        }
    }

    /**
     * Exclui todas as credenciais associadas ao usuário informado na tabela JDBC.
     *
     * @param username nome de usuário cujas credenciais serão excluídas.
     * @return quantidade de linhas removidas.
     * @throws IllegalStateException se ocorrer erro durante a exclusão no banco.
     */
    @Override
    public int deleteCredentialsByUsername(String username) {
        if (username == null || username.isBlank()) {
            return 0;
        }
        String sql = "DELETE FROM " + tableName + " WHERE username = ?";
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, username);
            return ps.executeUpdate();
        } catch (Exception e) {
            log.error("JDBC deleteCredentialsByUsername failed.", e);
            throw new IllegalStateException("JDBC delete failed.", e);
        }
    }

    /**
     * Retorna o conjunto de descritores de credenciais públicas associadas ao usuário no banco JDBC.
     *
     * @param username nome de usuário normalizado.
     * @return conjunto de {@link PublicKeyCredentialDescriptor} do usuário.
     */
    @Override
    public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
        Set<PublicKeyCredentialDescriptor> set = new LinkedHashSet<>();
        for (StoredWebAuthnCredential c : findByUsername(username)) {
            try {
                set.add(PublicKeyCredentialDescriptor.builder()
                        .id(ByteArray.fromBase64Url(c.getCredentialIdBase64Url()))
                        .type(PublicKeyCredentialType.PUBLIC_KEY)
                        .build());
            } catch (Base64UrlException e) {
                log.warn("Invalid credential_id in JDBC for user " + username, e);
            }
        }
        return set;
    }

    /**
     * Obtém o user handle do usuário a partir da primeira credencial registrada no banco JDBC.
     *
     * @param username nome de usuário normalizado.
     * @return {@link Optional} com o {@link ByteArray} do user handle, ou vazio se não encontrado.
     */
    @Override
    public Optional<ByteArray> getUserHandleForUsername(String username) {
        return findByUsername(username).stream()
                .findFirst()
                .map(c -> {
                    try {
                        return ByteArray.fromBase64Url(c.getUserHandleBase64Url());
                    } catch (Base64UrlException e) {
                        throw new IllegalStateException("Invalid user_handle in JDBC", e);
                    }
                });
    }

    /**
     * Busca no banco JDBC o nome de usuário correspondente ao user handle informado.
     *
     * @param userHandle identificador opaco do usuário em bytes.
     * @return {@link Optional} com o nome de usuário encontrado, ou vazio se não houver correspondência.
     */
    @Override
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        if (userHandle == null) {
            return Optional.empty();
        }
        String sql = "SELECT username FROM " + tableName + " WHERE user_handle = ?";
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, userHandle.getBase64Url());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return Optional.ofNullable(rs.getString("username"));
                }
            }
            return Optional.empty();
        } catch (Exception e) {
            log.error("JDBC getUsernameForUserHandle failed.", e);
            return Optional.empty();
        }
    }

    /**
     * Busca uma credencial registrada no banco JDBC pelo ID da credencial e, opcionalmente, pelo user handle.
     *
     * @param credentialId identificador da credencial em bytes.
     * @param userHandle   identificador opaco do usuário em bytes (pode ser nulo).
     * @return {@link Optional} contendo a {@link RegisteredCredential} encontrada, ou vazio caso contrário.
     */
    @Override
    public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
        if (credentialId == null) {
            return Optional.empty();
        }
        String sql = userHandle != null
                ? "SELECT credential_id, username, user_handle, public_key_cose, signature_count, nickname, created_at_epoch, last_used_at_epoch FROM " + tableName + " WHERE credential_id = ? AND user_handle = ?"
                : "SELECT credential_id, username, user_handle, public_key_cose, signature_count, nickname, created_at_epoch, last_used_at_epoch FROM " + tableName + " WHERE credential_id = ?";
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, credentialId.getBase64Url());
            if (userHandle != null) {
                ps.setString(2, userHandle.getBase64Url());
            }
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(InMemoryWebAuthnCredentialStore.toRegisteredCredential(mapRow(rs)));
                }
            }
            return Optional.empty();
        } catch (Exception e) {
            log.error("JDBC lookup failed.", e);
            return Optional.empty();
        }
    }

    /**
     * Busca no banco JDBC todas as credenciais registradas que correspondem ao ID da credencial informado.
     *
     * @param credentialId identificador da credencial em bytes.
     * @return conjunto de {@link RegisteredCredential} correspondentes.
     */
    @Override
    public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
        if (credentialId == null) {
            return Collections.emptySet();
        }
        String sql = "SELECT credential_id, username, user_handle, public_key_cose, signature_count, nickname, created_at_epoch, last_used_at_epoch FROM " + tableName + " WHERE credential_id = ?";
        Set<RegisteredCredential> matches = new LinkedHashSet<>();
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, credentialId.getBase64Url());
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    matches.add(InMemoryWebAuthnCredentialStore.toRegisteredCredential(mapRow(rs)));
                }
            }
        } catch (Exception e) {
            log.error("JDBC lookupAll failed.", e);
        }
        return matches;
    }

    /**
     * Converte a linha atual de um {@link ResultSet} JDBC em um objeto {@link StoredWebAuthnCredential}.
     *
     * @param rs cursor {@link ResultSet} posicionado em uma linha válida.
     * @return instância de {@link StoredWebAuthnCredential} preenchida com os dados da linha.
     * @throws SQLException se ocorrer erro ao ler alguma coluna do {@link ResultSet}.
     */
    private static StoredWebAuthnCredential mapRow(ResultSet rs) throws SQLException {
        return new StoredWebAuthnCredential(
                rs.getString("username"),
                rs.getString("credential_id"),
                rs.getString("user_handle"),
                rs.getString("public_key_cose"),
                rs.getLong("signature_count"),
                rs.getString("nickname"),
                Instant.ofEpochMilli(rs.getLong("created_at_epoch")),
                Instant.ofEpochMilli(rs.getLong("last_used_at_epoch"))
        );
    }
}
