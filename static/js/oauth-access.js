/* global document, window, FormData, DOMParser, setTimeout, clearTimeout */
'use strict';

// The editable Access card of the OAuth2 app form (views/partials/oauth_access.hbs):
//  - a level picked in a ui/level-menu renames its toggle and closes the menu. Choosing a mail level
//    over Custom leaves the custom lists alone: the server drops the scopes a level owns when it
//    stores the level (applyMailAccess() in lib/oauth/access-levels.js), so switching back keeps them;
//  - the custom and left-out scopes are chips, each list kept equal to its hidden field;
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

        // Scope lists typed in as chips (oauth_access_tags.hbs): the Custom and Left out rows

        for (const fieldElm of cardElm.querySelectorAll('[data-tag-field]')) {
            const tagsElm = fieldElm.querySelector('[data-tags]');
            const inputElm = fieldElm.querySelector('input[type="text"]');
            const valueElm = fieldElm.querySelector('[data-tag-value]');
            const chipTemplate = fieldElm.querySelector('template[data-chip-template]');

            const scopes = () => [...tagsElm.querySelectorAll('[data-scope]')].map(elm => elm.dataset.scope);

            // the hidden field is what the form posts
            const sync = () => {
                valueElm.value = scopes().join('\n');
                schedule();
            };

            const addTyped = () => {
                const known = new Set(scopes());
                for (const scope of inputElm.value.split(/[\s,]+/).filter(Boolean)) {
                    if (!known.has(scope)) {
                        known.add(scope);
                        const chipElm = chipTemplate.content.firstElementChild.cloneNode(true);
                        chipElm.dataset.scope = scope;
                        chipElm.querySelector('[data-chip-text]').textContent = scope;
                        chipElm.querySelector('[data-remove-scope]').setAttribute('aria-label', `Remove ${scope}`);
                        tagsElm.append(chipElm);
                    }
                }
                inputElm.value = '';
                sync();
            };

            inputElm.addEventListener('keydown', event => {
                if (event.key === 'Enter' || event.key === ',' || event.key === ' ') {
                    // Enter adds the scope instead of submitting the form
                    event.preventDefault();
                    addTyped();
                } else if (event.key === 'Backspace' && !inputElm.value) {
                    const lastElm = tagsElm.querySelector('[data-scope]:last-child');
                    if (lastElm) {
                        lastElm.remove();
                        sync();
                    }
                }
            });
            // a scope typed and left behind is added, not lost on submit
            inputElm.addEventListener('blur', () => inputElm.value.trim() && addTyped());
            // pasting a list adds every entry of it
            inputElm.addEventListener('paste', () => setTimeout(() => /[\s,]/.test(inputElm.value.trim()) && addTyped(), 0));

            tagsElm.addEventListener('click', event => {
                const removeElm = event.target.closest('[data-remove-scope]');
                if (removeElm) {
                    // inside the field's label: the click must not move focus by itself
                    event.preventDefault();
                    removeElm.closest('[data-scope]').remove();
                    sync();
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
