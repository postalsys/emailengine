/* global document, window, setTimeout, encodeURIComponent */
'use strict';

// The Change notifications card of a Gmail API application's form
// (views/partials/oauth_pubsub_notifications.hbs). A Gmail API app can only use a Pub/Sub app of its
// own Google Cloud project, so the cards of the other projects are hidden as the project ID changes.
// On a new app the default follows what is known: once the project has a healthy Pub/Sub app, real
// time with the one used by most Gmail apps is chosen, until the operator picks a mode or an app
// themselves; the status line says what was chosen and why. An edit keeps the stored choice and only
// suggests a Pub/Sub app.

(() => {
    const STATUS_CLASSES = { ok: 'badge-success', fail: 'badge-error', pending: 'badge-warning' };

    document.addEventListener('DOMContentLoaded', () => {
        const rootElm = document.getElementById('pubsub-notifications');
        if (!rootElm) {
            return;
        }
        const creating = rootElm.dataset.create === 'true';
        const projectElm = document.getElementById('googleProjectId');
        const readoutElm = document.getElementById('pubSubProjectReadout');
        const pollElm = document.getElementById('pubSubModePoll');
        const realtimeElm = document.getElementById('pubSubModeRealtime');
        const choicesElm = document.getElementById('pubSubChoices');
        const listElm = document.getElementById('pubSubList');
        const statusElm = document.getElementById('pubSubStatus');
        const suggestionElm = document.getElementById('pubSubSuggestion');
        const noProjectElm = document.getElementById('pubSubNoProject');
        const othersElm = document.getElementById('pubSubOthers');
        const emptyElm = document.getElementById('pubSubEmpty');
        const createLinkElm = document.getElementById('pubSubCreateLink');
        const templateElm = document.getElementById('pubSubCardTemplate');

        // an edit starts from what is stored, and so does a form sent back with an error
        let modeChosen = !creating || rootElm.dataset.chosen === 'true';
        let appChosen = !!listElm.querySelector('[data-pubsub-input]:checked');

        const project = () => (projectElm ? projectElm.value.trim() : '');
        const cards = () => [...listElm.querySelectorAll('[data-pubsub-card]')];
        const matching = () => cards().filter(cardElm => project() && cardElm.dataset.project === project());
        // the default: a healthy Pub/Sub app of the project, the one most Gmail apps use
        const best = () =>
            matching()
                .filter(cardElm => cardElm.dataset.status === 'ok')
                .sort((a, b) => Number(b.dataset.usedBy) - Number(a.dataset.usedBy))[0] || null;
        const nameOf = cardElm => cardElm.querySelector('[data-field="name"]').textContent;
        const inputOf = cardElm => cardElm.querySelector('[data-pubsub-input]');

        const say = text => {
            statusElm.textContent = text || '';
            statusElm.classList.toggle('hidden', !text);
        };

        const setRealtime = realtime => {
            realtimeElm.checked = realtime;
            pollElm.checked = !realtime;
            choicesElm.classList.toggle('hidden', !realtime);
        };

        // The default on a new app, and the pick that goes with real time
        const applyDefaults = matches => {
                const healthy = best();
                if (!modeChosen) {
                    setRealtime(!!healthy);
                }
                // a pick the form made follows the project; one the operator made stays, flagged if it no
                // longer matches
                if (!appChosen) {
                    const pick = realtimeElm.checked ? healthy || (matches.length === 1 ? matches[0] : null) : null;
                    for (const cardElm of cards()) {
                        inputOf(cardElm).checked = cardElm === pick;
                    }
                }
        };

        const update = () => {
            const projectId = project();
            if (readoutElm) {
                readoutElm.textContent = projectId || 'not set';
            }

            const matches = matching();
            applyDefaults(matches);
            for (const cardElm of cards()) {
                const match = matches.includes(cardElm);
                const checked = inputOf(cardElm).checked;
                // a stored link to another project stays visible, flagged, so it can be changed
                cardElm.classList.toggle('hidden', !match && !checked);
                cardElm.querySelector('[data-pubsub-mismatch]').classList.toggle('hidden', match || !checked || !projectId);
            }

            const others = cards().length - matches.length;
            othersElm.textContent =
                projectId && others
                    ? `${others} Pub/Sub ${others === 1 ? 'app' : 'apps'} in other projects ${others === 1 ? 'is' : 'are'} not offered: Gmail only publishes to a topic in ${projectId}.`
                    : '';
            othersElm.classList.toggle('hidden', !othersElm.textContent);
            noProjectElm.classList.toggle('hidden', !!projectId);
            emptyElm.classList.toggle('hidden', !projectId || matches.length > 0);
            emptyElm.querySelector('[data-project-name]').textContent = projectId;
            createLinkElm.href = `/admin/config/oauth/new?provider=gmailService&baseScopes=pubsub&googleProjectId=${encodeURIComponent(projectId)}`;

            const healthy = best();
            const suggest = !creating && pollElm.checked && healthy;
            suggestionElm.classList.toggle('hidden', !suggest);
            suggestionElm.classList.toggle('flex', !!suggest);
            if (suggest) {
                suggestionElm.querySelector('[data-suggested-name]').textContent = nameOf(healthy);
            }

            if (modeChosen) {
                say('');
            } else if (healthy) {
                say(`Real time is selected because ${projectId} has a working Pub/Sub app. Choose No Pub/Sub to keep mail access only.`);
            } else if (!projectId) {
                say(
                    `${projectElm && projectElm.closest('#pubsub-notifications') ? 'Enter the project ID' : 'Once the project ID is filled in under Credentials'} and EmailEngine looks for a Pub/Sub app; if it finds a working one, real time is chosen for you.`
                );
            } else if (!matches.length) {
                say(`No Pub/Sub app in ${projectId}, so this app starts without one.`);
            } else {
                say(`The Pub/Sub apps in ${projectId} are not working, so none is chosen for you.`);
            }
        };

        for (const modeElm of [pollElm, realtimeElm]) {
            modeElm.addEventListener('change', () => {
                modeChosen = true;
                setRealtime(realtimeElm.checked);
                update();
            });
        }
        listElm.addEventListener('change', event => {
            if (event.target.matches('[data-pubsub-input]')) {
                appChosen = true;
            }
        });
        if (projectElm) {
            projectElm.addEventListener('input', update);
        }
        document.getElementById('pubSubUseSuggestion').addEventListener('click', () => {
            modeChosen = true;
            setRealtime(true);
            update();
        });

        // A Pub/Sub app created in another tab: the list again, the checked one kept
        const refreshElm = document.getElementById('pubSubRefresh');
        refreshElm.addEventListener('click', () =>
            window.uiBusyAction(refreshElm, async () => {
                const res = await window.fetch('/admin/config/oauth/pubsub-apps', { headers: { accept: 'application/json' } });
                if (!res.ok) {
                    window.showToast('Could not load the Pub/Sub apps', 'alert-triangle');
                    return;
                }
                const { apps } = await res.json();
                const checkedElm = listElm.querySelector('[data-pubsub-input]:checked');
                const checkedId = checkedElm && checkedElm.value;
                listElm.replaceChildren(...apps.map(app => card(app, app.id === checkedId)));
                update();
                refreshElm.textContent = 'Refreshed';
                setTimeout(() => {
                    refreshElm.textContent = 'Refresh list';
                }, 1500);
            })
        );

        // One card from the template, filled in as text only
        const card = (app, checked) => {
            const cardElm = templateElm.content.firstElementChild.cloneNode(true);
            Object.assign(cardElm.dataset, { project: app.googleProjectId, status: app.status, usedBy: String(app.usedBy) });
            const inputElm = inputOf(cardElm);
            inputElm.value = app.id;
            inputElm.checked = checked;
            const field = name => cardElm.querySelector(`[data-field="${name}"]`);
            field('name').textContent = app.name;
            const badgeElm = field('status');
            badgeElm.textContent = app.statusLabel;
            badgeElm.classList.remove('badge-success', 'badge-error', 'badge-warning');
            badgeElm.classList.add(STATUS_CLASSES[app.status]);
            const topicElm = field('topic');
            topicElm.replaceChildren();
            if (app.topic) {
                const codeElm = document.createElement('code');
                codeElm.textContent = app.topic;
                topicElm.append('Topic ', codeElm);
            } else {
                topicElm.textContent = 'No topic yet';
            }
            field('used').textContent = `- ${app.usedBy ? `used by ${app.usedBy} Gmail ${app.usedBy === 1 ? 'app' : 'apps'}` : 'not used yet'}`;
            field('problem').textContent = app.problem ? `- ${app.problem}` : '';
            field('project').textContent = app.googleProjectId;
            return cardElm;
        };

        update();
    });
})();
