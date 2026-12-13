// Gesture Bridge: what the verification and password-reset pages share.
//
// The pages talk to the project's Supabase sign-in service directly.
// The key below is the project's PUBLISHABLE key: it is made to be public
// (the app carries the same one) and can only do what a signed-out
// visitor may do. Never put a secret or service-role key in this file.

var GB = (function () {
    'use strict';

    var SERVICE = 'https://lunceilyqgenaahzlxrx.supabase.co/auth/v1';
    var KEY = 'sb_publishable_F_TQHdIcgdsKcMOVxHOKWQ_pQV3ZJRV';

    var APP_LINK = 'gesturebridge://login';
    var RESET_PAGE = 'https://yashvinkumar.github.io/gesture-bridge-verification/reset-password.html';

    // ---------------------------------------------------------------
    // The link this page was opened with
    // ---------------------------------------------------------------

    /// Everything after "?" and after "#" in the address, as one list.
    function linkParts() {
        var parts = new URLSearchParams(window.location.search);

        new URLSearchParams(window.location.hash.replace(/^#/, ''))
            .forEach(function (value, key) { parts.set(key, value); });

        return parts;
    }

    /// Takes the one-time values out of the address bar, so they are not
    /// left in the browser's history or copied by mistake.
    function cleanAddress() {
        if (window.history && window.history.replaceState) {
            window.history.replaceState(null, '', window.location.pathname);
        }
    }

    /// 'expired', 'invalid' or null: what an error in the link says.
    function linkError(parts) {
        var code = (parts.get('error_code') || '').toLowerCase();
        var description = (parts.get('error_description') || '').toLowerCase();

        if (!parts.get('error') && !code && !description) return null;

        if (code === 'otp_expired' || description.indexOf('expired') >= 0) return 'expired';

        return 'invalid';
    }

    // ---------------------------------------------------------------
    // Calls to the sign-in service
    // ---------------------------------------------------------------

    /// A failed call: kind is 'network', 'expired', 'weak', 'same',
    /// 'wait', 'session' or 'other'.
    function Problem(kind, message, seconds) {
        this.kind = kind;
        this.message = message || '';
        this.seconds = seconds || 0;
    }

    function kindOf(status, body) {
        var code = String(body.error_code || body.code || '').toLowerCase();
        var message = String(body.msg || body.message || body.error_description || '').toLowerCase();

        if (code === 'otp_expired' || code === 'flow_state_expired' ||
            message.indexOf('expired') >= 0 || message.indexOf('invalid or has') >= 0) {
            return 'expired';
        }

        if (code === 'weak_password' || body.weak_password) return 'weak';
        if (code === 'same_password' || message.indexOf('different from the old') >= 0) return 'same';

        if (status === 429 || code.indexOf('rate_limit') >= 0 ||
            message.indexOf('security purposes') >= 0) {
            return 'wait';
        }

        if (status === 401 || code === 'session_not_found' || code === 'bad_jwt' ||
            code === 'no_authorization' || code === 'session_expired') {
            return 'session';
        }

        return 'other';
    }

    function call(method, path, body, accessToken) {
        var headers = { 'apikey': KEY, 'Content-Type': 'application/json' };

        if (accessToken) headers['Authorization'] = 'Bearer ' + accessToken;

        return fetch(SERVICE + path, {
            method: method,
            headers: headers,
            body: body ? JSON.stringify(body) : undefined,
        }).then(function (response) {
            return response.text().then(function (text) {
                var data = {};

                try { data = text ? JSON.parse(text) : {}; } catch (error) { data = {}; }

                if (response.ok) return data;

                var message = String(data.msg || data.message || data.error_description || '');
                var after = /after (\d+) seconds?/.exec(message.toLowerCase());

                throw new Problem(kindOf(response.status, data), message, after ? Number(after[1]) : 0);
            });
        }, function () {
            throw new Problem('network');
        });
    }

    /// Exchanges the one-time value of an email link for a sign-in.
    /// The service checks it: a wrong, old or already-used value fails.
    function verifyLink(tokenHash, type) {
        return call('POST', '/verify', { type: type, token_hash: tokenHash });
    }

    /// The account a sign-in belongs to; fails when the sign-in is not
    /// valid (any more).
    function account(accessToken) {
        return call('GET', '/user', null, accessToken);
    }

    function setPassword(accessToken, password) {
        return call('PUT', '/user', { password: password }, accessToken);
    }

    /// Ends the sign-in. scope 'global' also signs the account out on
    /// its other devices, 'local' only here.
    function signOut(accessToken, scope) {
        return call('POST', '/logout?scope=' + (scope || 'local'), null, accessToken)
            .catch(function () { /* the password change itself already succeeded */ });
    }

    /// Asks for a new reset email. The answer is the same whether or not
    /// an account uses the address.
    function sendResetEmail(email) {
        return call('POST', '/recover?redirect_to=' + encodeURIComponent(RESET_PAGE), { email: email });
    }

    // ---------------------------------------------------------------
    // The reset sign-in, kept for this browser tab only
    // ---------------------------------------------------------------

    var STORE = 'gb_reset_sign_in';
    var DONE = 'gb_reset_done';

    function remember(accessToken) {
        try { window.sessionStorage.setItem(STORE, accessToken); } catch (error) { /* private mode */ }
    }

    function remembered() {
        try { return window.sessionStorage.getItem(STORE); } catch (error) { return null; }
    }

    function forget() {
        try { window.sessionStorage.removeItem(STORE); } catch (error) { /* nothing kept */ }
    }

    function markDone() {
        try { window.sessionStorage.setItem(DONE, String(Date.now())); } catch (error) { /* shown anyway */ }
    }

    /// True when this tab changed a password in the last ten minutes.
    function wasDone() {
        try {
            var at = Number(window.sessionStorage.getItem(DONE) || 0);

            return at > 0 && Date.now() - at < 10 * 60 * 1000;
        } catch (error) {
            return false;
        }
    }

    // ---------------------------------------------------------------
    // Password rules (the same as in the app)
    // ---------------------------------------------------------------

    function passwordChecks(password) {
        return {
            length: password.length >= 8,
            cases: /[A-Z]/.test(password) && /[a-z]/.test(password),
            number: /[0-9]/.test(password),
            symbol: /[^A-Za-z0-9\s]/.test(password),
        };
    }

    function passwordIsValid(password) {
        var checks = passwordChecks(password);

        return checks.length && checks.cases && checks.number;
    }

    /// 0 (empty) to 4 (strong).
    function passwordStrength(password) {
        if (!password) return 0;

        var checks = passwordChecks(password);
        var points = (checks.length ? 1 : 0) + (checks.cases ? 1 : 0) +
            (checks.number ? 1 : 0) + ((checks.symbol || password.length >= 12) ? 1 : 0);

        return Math.max(1, points);
    }

    function emailLooksRight(email) {
        return /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email);
    }

    // ---------------------------------------------------------------
    // Page helpers
    // ---------------------------------------------------------------

    /// Shows the page state with this id and hides the others.
    function show(id) {
        var states = document.querySelectorAll('[data-state]');

        for (var i = 0; i < states.length; i++) {
            states[i].hidden = states[i].getAttribute('data-state') !== id;
        }

        var heading = document.querySelector('[data-state="' + id + '"] h1');

        if (heading) {
            document.title = 'Gesture Bridge - ' + heading.textContent.trim();
            heading.setAttribute('tabindex', '-1');
            heading.focus({ preventScroll: true });
        }
    }

    function waitText(seconds) {
        if (!seconds) return 'Too many attempts. Please wait a minute and try again.';

        return 'Too many attempts. Please try again in ' + seconds + ' seconds.';
    }

    return {
        APP_LINK: APP_LINK,
        linkParts: linkParts,
        cleanAddress: cleanAddress,
        linkError: linkError,
        verifyLink: verifyLink,
        account: account,
        setPassword: setPassword,
        signOut: signOut,
        sendResetEmail: sendResetEmail,
        remember: remember,
        remembered: remembered,
        forget: forget,
        markDone: markDone,
        wasDone: wasDone,
        passwordChecks: passwordChecks,
        passwordIsValid: passwordIsValid,
        passwordStrength: passwordStrength,
        emailLooksRight: emailLooksRight,
        show: show,
        waitText: waitText,
    };
})();
