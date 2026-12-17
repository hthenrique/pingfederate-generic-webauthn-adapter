package io.pingfederate.genericwebauthn.security;

import javax.servlet.http.HttpServletResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.regex.Pattern;

/**
 * Security utilities for CSRF tokens, CSP nonces, HTTP security headers,
 * username validation/normalization, and safe HTML/JSON escaping.
 */
public final class SecurityUtils {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final Pattern SAFE_USERNAME_PATTERN = Pattern.compile("^[A-Za-z0-9._@+\\\\-]{1,256}$");
    private static final Pattern SAFE_TABLE_NAME_PATTERN = Pattern.compile("^[A-Za-z0-9_.]{1,64}$");
    private static final Pattern SAFE_COLOR_PATTERN = Pattern.compile("^#[0-9A-Fa-f]{6}$");

    /**
     * Construtor privado para impedir a instanciação desta classe utilitária.
     */
    private SecurityUtils() {
    }

    /**
     * Gera um token aleatório criptograficamente seguro codificado em Base64 URL sem preenchimento.
     *
     * @param numBytes quantidade de bytes aleatórios a serem gerados.
     * @return token aleatório codificado em Base64 URL.
     */
    public static String generateRandomToken(int numBytes) {
        byte[] bytes = new byte[numBytes];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /**
     * Compara duas strings em tempo constante para mitigar ataques de temporização (timing attacks).
     *
     * @param expected valor esperado para comparação.
     * @param actual   valor recebido a ser verificado.
     * @return {@code true} se ambos os valores não forem nulos e forem idênticos; {@code false} caso contrário.
     */
    public static boolean constantTimeEquals(String expected, String actual) {
        if (expected == null || actual == null) {
            return false;
        }
        return MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                actual.getBytes(StandardCharsets.UTF_8)
        );
    }

    /**
     * Valida se o nome de usuário informado segue o padrão seguro permitido.
     *
     * @param username nome de usuário a ser validado.
     * @return {@code true} se o nome de usuário for válido e não vazio; {@code false} caso contrário.
     */
    public static boolean isValidUsername(String username) {
        if (username == null) {
            return false;
        }
        String trimmed = username.trim();
        return !trimmed.isEmpty() && SAFE_USERNAME_PATTERN.matcher(trimmed).matches();
    }

    /**
     * Sanitiza e valida o nome de uma tabela SQL para evitar injeção de SQL.
     *
     * @param tableName nome da tabela configurada.
     * @param fallback  nome padrão utilizado caso {@code tableName} seja nulo ou vazio.
     * @return nome da tabela sanitizado ou o valor de {@code fallback}.
     * @throws IllegalArgumentException se o nome da tabela contiver caracteres inválidos.
     */
    public static String sanitizeTableName(String tableName, String fallback) {
        if (tableName == null || tableName.isBlank()) {
            return fallback;
        }
        String trimmed = tableName.trim();
        if (!SAFE_TABLE_NAME_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException("Invalid SQL table name: " + trimmed);
        }
        return trimmed;
    }

    /**
     * Sanitiza uma cor em formato hexadecimal (#RRGGBB), retornando um valor padrão se inválida.
     *
     * @param color    cor hexadecimal informada.
     * @param fallback cor padrão utilizada caso {@code color} seja nula, vazia ou inválida.
     * @return cor hexadecimal válida ou {@code fallback}.
     */
    public static String sanitizeHexColor(String color, String fallback) {
        if (color == null || color.isBlank()) {
            return fallback;
        }
        String trimmed = color.trim();
        return SAFE_COLOR_PATTERN.matcher(trimmed).matches() ? trimmed : fallback;
    }

    /**
     * Sanitiza o apelido de uma credencial removendo caracteres de controle e HTML perigosos,
     * limitando o tamanho máximo a 64 caracteres.
     *
     * @param nickname apelido informado pelo usuário.
     * @return apelido sanitizado ou {@code "Passkey"} caso o valor seja nulo ou vazio após limpeza.
     */
    public static String sanitizeNickname(String nickname) {
        if (nickname == null || nickname.isBlank()) {
            return "Passkey";
        }
        String cleaned = nickname.replaceAll("[\\p{Cntrl}<>\"'&]", "").trim();
        if (cleaned.isEmpty()) {
            return "Passkey";
        }
        return cleaned.length() > 64 ? cleaned.substring(0, 64) : cleaned;
    }

    /**
     * Escapa caracteres especiais em uma string JSON para incorporação segura dentro de tags {@code <script>}.
     *
     * @param json conteúdo JSON bruto a ser escapado.
     * @return string JSON escapada ou {@code "null"} caso a entrada seja nula ou vazia.
     */
    public static String escapeJsonForScriptTag(String json) {
        if (json == null || json.isBlank()) {
            return "null";
        }
        return json
                .replace("<", "\\u003c")
                .replace(">", "\\u003e")
                .replace("&", "\\u0026")
                .replace("\u2028", "\\u2028")
                .replace("\u2029", "\\u2029");
    }

    /**
     * Escapa caracteres especiais HTML para prevenir vulnerabilidades de XSS.
     *
     * @param input texto bruto a ser escapado.
     * @return texto com entidades HTML escapadas, ou string vazia se {@code input} for nulo.
     */
    public static String escapeHtml(String input) {
        if (input == null) {
            return "";
        }
        return input
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#x27;");
    }

    /**
     * Aplica cabeçalhos HTTP de segurança (Cache-Control, CSP, X-Frame-Options, etc.) na resposta.
     *
     * @param resp     objeto {@link HttpServletResponse} onde os cabeçalhos serão definidos.
     * @param cspNonce nonce criptográfico utilizado na diretiva {@code script-src} da Content-Security-Policy.
     */
    public static void applySecurityHeaders(HttpServletResponse resp, String cspNonce) {
        if (resp == null) {
            return;
        }
        resp.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
        resp.setHeader("Pragma", "no-cache");
        resp.setHeader("X-Content-Type-Options", "nosniff");
        resp.setHeader("X-Frame-Options", "DENY");
        resp.setHeader("Referrer-Policy", "no-referrer");
        resp.setHeader(
                "Content-Security-Policy",
                "default-src 'self'; "
                        + "script-src 'self' 'nonce-" + cspNonce + "'; "
                        + "style-src 'self' 'unsafe-inline'; "
                        + "img-src 'self' data:; "
                        + "connect-src 'self'; "
                        + "frame-ancestors 'none'; "
                        + "base-uri 'self'; "
                        + "form-action 'self'"
        );
    }
}
