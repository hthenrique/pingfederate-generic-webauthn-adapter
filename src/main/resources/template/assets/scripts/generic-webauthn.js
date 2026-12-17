(function () {
    "use strict";

    /**
     * Converte uma string codificada em Base64 URL para um ArrayBuffer.
     *
     * @param {string} base64url texto codificado no formato Base64 URL.
     * @returns {ArrayBuffer} buffer binário decodificado.
     */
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

    /**
     * Converte um ArrayBuffer em uma string codificada no formato Base64 URL sem preenchimento.
     *
     * @param {ArrayBuffer} buffer buffer binário a ser codificado.
     * @returns {string} representação em Base64 URL.
     */
    function bufferToBase64Url(buffer) {
        var bytes = new Uint8Array(buffer);
        var str = "";
        for (var i = 0; i < bytes.byteLength; i++) {
            str += String.fromCharCode(bytes[i]);
        }
        return window.btoa(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    }

    /**
     * Atualiza a mensagem de status exibida ao usuário na interface WebAuthn.
     *
     * @param {string} msg texto informativo ou de erro a ser exibido.
     */
    function setStatus(msg) {
        var el = document.getElementById("gwa-status");
        if (el) {
            el.textContent = msg || "";
        }
    }

    /**
     * Decodifica os campos binários (challenge, user.id e excludeCredentials) das opções de criação WebAuthn.
     *
     * @param {Object} opts objeto de opções retornado pelo servidor para registro de credencial.
     * @returns {Object} objeto formatado para {@code navigator.credentials.create()}.
     */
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

    /**
     * Decodifica os campos binários (challenge e allowCredentials) das opções de autenticação WebAuthn.
     *
     * @param {Object} opts objeto de opções retornado pelo servidor para asserção.
     * @returns {Object} objeto formatado para {@code navigator.credentials.get()}.
     */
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

    /**
     * Serializa a resposta de registro ({@link PublicKeyCredential}) retornada pelo navegador em JSON.
     *
     * @param {PublicKeyCredential} cred credencial criada pelo autenticador.
     * @returns {string} string JSON contendo os dados de atestação codificados em Base64 URL.
     */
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

    /**
     * Serializa a resposta de asserção ({@link PublicKeyCredential}) retornada pelo navegador em JSON.
     *
     * @param {PublicKeyCredential} cred asserção gerada pelo autenticador.
     * @returns {string} string JSON contendo assinatura, authenticatorData, clientDataJSON e userHandle.
     */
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

        /**
         * Executa a cerimônia WebAuthn (registro ou autenticação) no navegador e envia o resultado no formulário.
         *
         * @returns {Promise<void>} promessa concluída após a execução da cerimônia ou tratamento de erro.
         */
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
