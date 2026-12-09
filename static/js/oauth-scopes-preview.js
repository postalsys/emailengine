/* global document, fetch, FormData, setTimeout, clearTimeout */
'use strict';

// Keeps the scope list of the OAuth2 app form (#scopes-preview in views/partials/oauth_form.hbs)
// current while the form is filled in. The server renders it (POST /admin/config/oauth/scopes-preview)
// from the same appPermissions() the registered app's page uses, so the form never derives the
// scope list differently from the sign-in.

(() => {
    // The fields the scope list depends on, as the route accepts them
    const FIELDS = [
        'provider',
        'baseScopes',
        'cloud',
        'calendarAccess',
        'contactsAccess',
        'tasksAccess',
        'extraScopes',
        'skipScopes',
        'googleProjectId',
        'serviceClient',
        'authMethod'
    ];

    document.addEventListener('DOMContentLoaded', () => {
        const previewElm = document.getElementById('scopes-preview');
        const formElm = previewElm && previewElm.closest('form');
        if (!formElm) {
            return;
        }

        let timer = null;
        let sequence = 0;

        const refresh = async () => {
            const current = ++sequence;
            // FormData leaves out disabled controls, which is how a hidden section stays out
            const formData = new FormData(formElm);
            const payload = { actionCreate: previewElm.dataset.actionCreate === 'true' };
            for (const key of ['crumb', ...FIELDS]) {
                const value = formData.get(key);
                if (typeof value === 'string') {
                    payload[key] = value;
                }
            }
            try {
                const res = await fetch('/admin/config/oauth/scopes-preview', {
                    method: 'post',
                    headers: { 'content-type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                if (!res.ok || current !== sequence) {
                    // a stale answer, or one for fields still being typed: keep the list shown
                    return;
                }
                const data = await res.json();
                if (current === sequence) {
                    previewElm.innerHTML = data.html || '';
                }
            } catch {
                // the list is guidance; a failed refresh keeps the previous one
            }
        };

        const schedule = () => {
            clearTimeout(timer);
            timer = setTimeout(refresh, 250);
        };

        const watches = event => event.target && FIELDS.includes(event.target.name);
        formElm.addEventListener('change', event => watches(event) && schedule());
        formElm.addEventListener('input', event => watches(event) && schedule());
        // the scope presets and the base scope tabs set values from script, which fires no event
        formElm.addEventListener('click', event => event.target.closest('.account-type-btn, .base-scopes-radio, [role="tab"]') && schedule());
    });
})();
