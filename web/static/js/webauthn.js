document.addEventListener('DOMContentLoaded', () => {
    const statusBox = document.getElementById('webauthn-status');
    const registerBtn = document.getElementById('webauthn-register-btn');
    const twoFABtn = document.getElementById('webauthn-2fa-btn');
    const passkeyBtn = document.getElementById('passkey-login-btn');
    const stepUpBtn = document.getElementById('webauthn-stepup-btn');

    if (!registerBtn && !twoFABtn && !passkeyBtn && !stepUpBtn) {
        return;
    }

    const getMsg = (attr, fallback) => {
        if (statusBox && statusBox.getAttribute(attr)) {
            return statusBox.getAttribute(attr);
        }
        return fallback;
    };

    const showError = (msg) => {
        if (!statusBox) {
            window.alert(msg);
            return;
        }
        statusBox.textContent = msg;
        statusBox.hidden = false;
    };

    const clearError = () => {
        if (statusBox) {
            statusBox.textContent = '';
            statusBox.hidden = true;
        }
    };

    const fromBase64URL = (base64url) => {
        const padded = String(base64url)
            .replace(/-/g, '+')
            .replace(/_/g, '/')
            .padEnd(Math.ceil(String(base64url).length / 4) * 4, '=');
        const binary = window.atob(padded);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i += 1) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes.buffer;
    };

    const toBase64URL = (buffer) => {
        const bytes = new Uint8Array(buffer);
        let binary = '';
        for (let i = 0; i < bytes.byteLength; i += 1) {
            binary += String.fromCharCode(bytes[i]);
        }
        return window.btoa(binary)
            .replace(/\+/g, '-')
            .replace(/\//g, '_')
            .replace(/=+$/g, '');
    };

    const ensureSupported = () => {
        if (!window.PublicKeyCredential || !navigator.credentials) {
            showError(getMsg('data-msg-unsupported', 'WebAuthn is not supported in this browser or requires HTTPS / localhost.'));
            return false;
        }
        return true;
    };

    const postJSON = async (url, bodyObj) => {
        const opts = {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
                Accept: 'application/json',
            },
        };
        if (bodyObj !== undefined) {
            opts.headers['Content-Type'] = 'application/json';
            opts.body = JSON.stringify(bodyObj);
        }
        const resp = await window.fetch(url, opts);
        let data = null;
        try {
            data = await resp.json();
        } catch (_) {
            // Non-JSON error body
        }
        if (!resp.ok) {
            const errMsg = (data && data.error) || getMsg('data-msg-failed', 'WebAuthn verification failed.');
            throw new Error(errMsg);
        }
        return data;
    };

    const serializeAssertion = (assertion) => {
        const response = {
            authenticatorData: toBase64URL(assertion.response.authenticatorData),
            clientDataJSON: toBase64URL(assertion.response.clientDataJSON),
            signature: toBase64URL(assertion.response.signature),
        };
        if (assertion.response.userHandle && assertion.response.userHandle.byteLength > 0) {
            response.userHandle = toBase64URL(assertion.response.userHandle);
        }
        const payload = {
            id: assertion.id,
            rawId: toBase64URL(assertion.rawId),
            type: assertion.type,
            response,
            clientExtensionResults: typeof assertion.getClientExtensionResults === 'function'
                ? assertion.getClientExtensionResults()
                : {},
        };
        if (assertion.authenticatorAttachment) {
            payload.authenticatorAttachment = assertion.authenticatorAttachment;
        }
        return payload;
    };

    const runAssertionFlow = async (beginURL, finishURL, triggerBtn) => {
        if (!ensureSupported()) return;
        clearError();
        if (triggerBtn) triggerBtn.disabled = true;

        try {
            const options = await postJSON(beginURL);
            const publicKey = options.publicKey;
            publicKey.challenge = fromBase64URL(publicKey.challenge);
            if (Array.isArray(publicKey.allowCredentials)) {
                publicKey.allowCredentials = publicKey.allowCredentials.map((cred) => ({
                    ...cred,
                    id: fromBase64URL(cred.id),
                }));
            }

            const assertion = await navigator.credentials.get({ publicKey });
            if (!assertion) {
                throw new Error(getMsg('data-msg-cancelled', 'Security key / passkey ceremony was cancelled.'));
            }

            const result = await postJSON(finishURL, serializeAssertion(assertion));
            if (result && typeof result.redirect === 'string' && result.redirect.startsWith('/') && !result.redirect.startsWith('//') && !result.redirect.includes('\\')) {
                window.location.assign(result.redirect);
                return;
            }
            window.location.reload();
        } catch (err) {
            if (err && (err.name === 'NotAllowedError' || err.name === 'AbortError')) {
                showError(getMsg('data-msg-cancelled', 'Security key / passkey ceremony was cancelled or timed out.'));
            } else {
                showError((err && err.message) || getMsg('data-msg-failed', 'WebAuthn verification failed.'));
            }
        } finally {
            if (triggerBtn) triggerBtn.disabled = false;
        }
    };

    if (registerBtn) {
        registerBtn.addEventListener('click', async () => {
            if (!ensureSupported()) return;
            clearError();
            registerBtn.disabled = true;

            const nameInput = document.getElementById('webauthn-key-name');
            const label = nameInput ? nameInput.value.trim() : '';
            const query = label ? `?name=${encodeURIComponent(label)}` : '';

            try {
                const options = await postJSON(`/webauthn/register/begin${query}`);
                const publicKey = options.publicKey;
                publicKey.challenge = fromBase64URL(publicKey.challenge);
                publicKey.user.id = fromBase64URL(publicKey.user.id);
                if (Array.isArray(publicKey.excludeCredentials)) {
                    publicKey.excludeCredentials = publicKey.excludeCredentials.map((cred) => ({
                        ...cred,
                        id: fromBase64URL(cred.id),
                    }));
                }

                const credential = await navigator.credentials.create({ publicKey });
                if (!credential) {
                    throw new Error(getMsg('data-msg-cancelled', 'Security key / passkey ceremony was cancelled.'));
                }

                const payload = {
                    id: credential.id,
                    rawId: toBase64URL(credential.rawId),
                    type: credential.type,
                    response: {
                        attestationObject: toBase64URL(credential.response.attestationObject),
                        clientDataJSON: toBase64URL(credential.response.clientDataJSON),
                    },
                    clientExtensionResults: typeof credential.getClientExtensionResults === 'function'
                        ? credential.getClientExtensionResults()
                        : {},
                };
                if (typeof credential.response.getTransports === 'function') {
                    payload.response.transports = credential.response.getTransports();
                }
                if (credential.authenticatorAttachment) {
                    payload.authenticatorAttachment = credential.authenticatorAttachment;
                }

                const result = await postJSON(`/webauthn/register/finish${query}`, payload);
                if (result && typeof result.redirect === 'string' && result.redirect.startsWith('/') && !result.redirect.startsWith('//') && !result.redirect.includes('\\')) {
                    window.location.assign(result.redirect);
                    return;
                }
                window.location.reload();
            } catch (err) {
                if (err && (err.name === 'NotAllowedError' || err.name === 'AbortError')) {
                    showError(getMsg('data-msg-cancelled', 'Security key / passkey ceremony was cancelled or timed out.'));
                } else {
                    showError((err && err.message) || getMsg('data-msg-failed', 'WebAuthn verification failed.'));
                }
            } finally {
                registerBtn.disabled = false;
            }
        });
    }

    if (twoFABtn) {
        twoFABtn.addEventListener('click', () => {
            runAssertionFlow('/login/2fa/webauthn/begin', '/login/2fa/webauthn/finish', twoFABtn);
        });
    }

    if (passkeyBtn) {
        passkeyBtn.addEventListener('click', () => {
            runAssertionFlow('/login/passkey/begin', '/login/passkey/finish', passkeyBtn);
        });
    }

    if (stepUpBtn) {
        stepUpBtn.addEventListener('click', () => {
            runAssertionFlow('/security/step-up/webauthn/begin', '/security/step-up/webauthn/finish', stepUpBtn);
        });
    }
});
