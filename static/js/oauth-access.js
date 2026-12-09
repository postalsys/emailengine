/* global document, window, FormData, DOMParser, setTimeout, clearTimeout */
'use strict';

// The editable Access card of the OAuth2 app form (views/partials/oauth_access.hbs):
//  - a level picked in a ui/level-menu renames its toggle and closes the menu. Choosing a mail level
//    over Custom leaves the custom lists alone: the server drops the scopes a level owns when it
//    stores the level (applyMailAccess() in lib/oauth/access-levels.js), so switching back keeps them;
//  - the custom scopes are chips, kept equal to the hidden extraScopes field;
//  - whenever a choice the scopes depend on changes, the card is rendered again by the server
//    (POST /admin/config/oauth/scopes-preview, the same appPermissions() the app page uses) and
//    every [data-live] part of that render replaces its counterpart here. The inputs are never
//    replaced, so focus and open menus survive a refresh.

(() => {
    // The fields the scopes depend on, as the preview route accepts them
    const FIELDS = [
        'provider',
        'baseScopes',
        'cloud',
        'mailAccess',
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
        const cardElm = document.querySelector('#oauth-access[data-editable]');
        const formElm = cardElm && cardElm.closest('form');
        if (!formElm) {
            return;
        }

        let timer = null;
        let sequence = 0;

        const refresh = async () => {
            const current = ++sequence;
            // FormData leaves out disabled controls, which is how a hidden section stays out
            const formData = new FormData(formElm);
            const payload = { actionCreate: cardElm.dataset.actionCreate === 'true' };
            for (const key of FIELDS) {
                const value = formData.get(key);
                if (typeof value === 'string') {
                    payload[key] = value;
                }
            }
            // a stored app's form names its base scope instead of offering it
            if (!payload.baseScopes) {
                payload.baseScopes = cardElm.dataset.appBaseScopes;
            }
            try {
                const data = await window.uiPostJson('/admin/config/oauth/scopes-preview', payload);
                if (current !== sequence || !data.html) {
                    // a stale answer, or none for a Pub/Sub app: keep what is shown
                    return;
                }
                const rendered = new DOMParser().parseFromString(data.html, 'text/html');
                for (const sourceElm of rendered.querySelectorAll('[data-live]')) {
                    const targetElm = cardElm.querySelector(`[data-live="${sourceElm.dataset.live}"]`);
                    if (targetElm) {
                        targetElm.className = sourceElm.className;
                        targetElm.innerHTML = sourceElm.innerHTML;
                    }
                }
            } catch {
                // the scopes are guidance; a failed refresh keeps the previous ones
            }
        };

        const schedule = () => {
            clearTimeout(timer);
            timer = setTimeout(refresh, 200);
        };

        // Custom scopes

        const chipsElm = cardElm.querySelector('[data-custom-scopes]');
        const extraScopesElm = cardElm.querySelector('#extraScopes');
        const inputElm = cardElm.querySelector('#customScopeInput');

        const chipScopes = () => (chipsElm ? [...chipsElm.querySelectorAll('[data-scope]')].map(elm => elm.dataset.scope) : []);

        const syncChips = () => {
            if (extraScopesElm) {
                extraScopesElm.value = chipScopes().join('\n');
                schedule();
            }
        };

        const chipTemplate = cardElm.querySelector('template[data-chip-template]');
        const addChip = scope => {
            const chipElm = chipTemplate.content.firstElementChild.cloneNode(true);
            chipElm.dataset.scope = scope;
            chipElm.querySelector('[data-chip-text]').textContent = scope;
            chipElm.querySelector('[data-remove-scope]').setAttribute('aria-label', `Remove ${scope}`);
            chipsElm.append(chipElm);
        };

        const addFromInput = () => {
            const known = new Set(chipScopes());
            for (const scope of inputElm.value.split(/[\s,]+/).filter(Boolean)) {
                if (!known.has(scope)) {
                    known.add(scope);
                    addChip(scope);
                }
            }
            inputElm.value = '';
            syncChips();
        };

        if (chipsElm && inputElm) {
            cardElm.querySelector('#customScopeAdd').addEventListener('click', addFromInput);
            inputElm.addEventListener('keydown', event => {
                // Enter adds the scope instead of submitting the form
                if (event.key === 'Enter') {
                    event.preventDefault();
                    addFromInput();
                }
            });
            chipsElm.addEventListener('click', event => {
                const removeElm = event.target.closest('[data-remove-scope]');
                if (removeElm) {
                    removeElm.closest('[data-scope]').remove();
                    syncChips();
                    inputElm.focus();
                }
            });
        }

        // Level menus

        cardElm.addEventListener('change', event => {
            const radioElm = event.target;
            const menuElm = radioElm.closest('[data-level-menu]');
            if (!menuElm || radioElm.type !== 'radio') {
                return;
            }
            const labelElm = menuElm.querySelector('[data-level-label]');
            labelElm.textContent = radioElm.dataset.levelName;
            labelElm.classList.toggle('font-normal', radioElm.value === 'none');
            labelElm.classList.toggle('text-base-content/60', radioElm.value === 'none');
            if (window.HSDropdown) {
                window.HSDropdown.close(menuElm);
            }
        });

        const watches = event => event.target && FIELDS.includes(event.target.name);
        formElm.addEventListener('change', event => watches(event) && schedule());
        formElm.addEventListener('input', event => watches(event) && schedule());
        // the base scope tabs can be set from script, which fires no change event
        formElm.addEventListener('click', event => event.target.closest('.base-scopes-radio, [role="tab"]') && schedule());
    });
})();
