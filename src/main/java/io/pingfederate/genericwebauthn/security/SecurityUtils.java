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

    private SecurityUtils() {
    }

    public static String generateRandomToken(int numBytes) {
        byte[] bytes = new byte[numBytes];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static boolean constantTimeEquals(String expected, String actual) {
        if (expected == null || actual == null) {
            return false;
        }
        return MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                actual.getBytes(StandardCharsets.UTF_8)
        );
    }

    public static boolean isValidUsername(String username) {
        if (username == null) {
            return false;
        }
        String trimmed = username.trim();
        return !trimmed.isEmpty() && SAFE_USERNAME_PATTERN.matcher(trimmed).matches();
    }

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

    public static String sanitizeHexColor(String color, String fallback) {
        if (color == null || color.isBlank()) {
            return fallback;
        }
        String trimmed = color.trim();
        return SAFE_COLOR_PATTERN.matcher(trimmed).matches() ? trimmed : fallback;
    }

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
