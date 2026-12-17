(function () {
    "use strict";

    function base64UrlToBuffer(base64url) {
        var padding = "=".repeat((4 - (base64url.length % 4)) % 4);
        var base64 = (base64url + padding).replace(/-/g, "+").replace(/_/g, "/");
        var raw = window.atob(base64);
        var arr = new Uint8Array(raw.length);
        for (var i = 0; i < raw.length; i++) {
            arr[i] = raw.charCodeAt(i);
        }
        return arr.buffer;
    }

    function bufferToBase64Url(buffer) {
        var bytes = new Uint8Array(buffer);
        var str = "";
        for (var i = 0; i < bytes.byteLength; i++) {
            str += String.fromCharCode(bytes[i]);
        }
        return window.btoa(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    }

    function setStatus(msg) {
        var el = document.getElementById("gwa-status");
        if (el) {
            el.textContent = msg || "";
        }
    }

    function decodeCreationOptions(opts) {
        var publicKey = opts.publicKey || opts;
        publicKey.challenge = base64UrlToBuffer(publicKey.challenge);
        if (publicKey.user && publicKey.user.id) {
            publicKey.user.id = base64UrlToBuffer(publicKey.user.id);
        }
        if (Array.isArray(publicKey.excludeCredentials)) {
            publicKey.excludeCredentials = publicKey.excludeCredentials.map(function (c) {
                return Object.assign({}, c, { id: base64UrlToBuffer(c.id) });
            });
        }
        return { publicKey: publicKey };
    }

    function decodeRequestOptions(opts) {
        var publicKey = opts.publicKey || opts;
        publicKey.challenge = base64UrlToBuffer(publicKey.challenge);
        if (Array.isArray(publicKey.allowCredentials)) {
            publicKey.allowCredentials = publicKey.allowCredentials.map(function (c) {
                return Object.assign({}, c, { id: base64UrlToBuffer(c.id) });
            });
        }
        return { publicKey: publicKey };
    }

    function serializeRegistration(cred) {
        return JSON.stringify({
            id: cred.id,
            rawId: bufferToBase64Url(cred.rawId),
            type: cred.type,
            clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
            response: {
                attestationObject: bufferToBase64Url(cred.response.attestationObject),
                clientDataJSON: bufferToBase64Url(cred.response.clientDataJSON),
                transports: cred.response.getTransports ? cred.response.getTransports() : []
            }
        });
    }

    function serializeAssertion(cred) {
        return JSON.stringify({
            id: cred.id,
            rawId: bufferToBase64Url(cred.rawId),
            type: cred.type,
            clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
            response: {
                authenticatorData: bufferToBase64Url(cred.response.authenticatorData),
                clientDataJSON: bufferToBase64Url(cred.response.clientDataJSON),
                signature: bufferToBase64Url(cred.response.signature),
                userHandle: cred.response.userHandle ? bufferToBase64Url(cred.response.userHandle) : null
            }
        });
    }

    document.addEventListener("DOMContentLoaded", function () {
        var bootstrapEl = document.getElementById("gwa-bootstrap");
        var triggerBtn = document.getElementById("gwa-trigger-btn");
        var form = document.getElementById("gwa-ceremony-form");
        var credInput = document.getElementById("gwa-credential-json");

        if (!bootstrapEl || !triggerBtn || !form || !credInput) {
            return;
        }

        var payload = JSON.parse(bootstrapEl.textContent || "{}");
        if (!window.PublicKeyCredential || !navigator.credentials) {
            setStatus("Este navegador nao suporta WebAuthn / Passkeys.");
            triggerBtn.disabled = true;
            return;
        }

        async function runCeremony() {
            triggerBtn.disabled = true;
            try {
                if (payload.mode === "register") {
                    setStatus("Aguardando confirmacao do autenticador para registrar Passkey...");
                    var cred = await navigator.credentials.create(decodeCreationOptions(payload.options));
                    credInput.value = serializeRegistration(cred);
                    form.submit();
                } else if (payload.mode === "authenticate") {
                    setStatus("Aguardando verificacao da Passkey...");
                    var assertion = await navigator.credentials.get(decodeRequestOptions(payload.options));
                    credInput.value = serializeAssertion(assertion);
                    form.submit();
                }
            } catch (err) {
                setStatus("Operacao WebAuthn nao concluida: " + (err && err.message ? err.message : String(err)));
                triggerBtn.disabled = false;
            }
        }

        triggerBtn.addEventListener("click", runCeremony);
    });
})();
