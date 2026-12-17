/* global document, window */
'use strict';

// The code-free filter section of the webhook route form (views/partials/webhook_form.hbs) and of
// the AI page's "Which emails to send" card (views/config/ai.hbs): condition rows, the mode
// choice, the "what to send" choice and template examples (webhook routes only) and the filter
// test, which asks the server to run the filter (the form's data-filter-test-url) so the page
// never evaluates a filter differently from the path that applies it. The test answers
// { error } or { matches, reason?, verdict?, body? }; a body is shown when there is one.

(() => {
    // Bodies for common destinations, offered as a starting point for the JSON template
    const TEMPLATE_EXAMPLES = {
        slack: {
            text: 'New email from {{data.from}}: {{data.subject|"(no subject)"}}',
            blocks: [
                { type: 'section', text: { type: 'mrkdwn', text: '*From:* {{data.from}}\n*Subject:* {{data.subject|"(no subject)"}}' } },
                { type: 'context', elements: [{ type: 'mrkdwn', text: 'Account {{account}}' }] }
            ]
        },
        // Discord limits every embed field and rejects an oversized one, so each value is truncated;
        // allowed_mentions keeps an "@everyone" in a subject from pinging the channel
        discord: {
            embeds: [
                {
                    author: { name: '{{data.from.name|data.from.address|"Unknown sender"|truncate:256}}' },
                    title: '{{data.subject|"(no subject)"|truncate:256}}',
                    description: '{{data.text.plain|"(no preview)"|truncate:2000}}',
                    footer: { text: '{{account|truncate:200}}' }
                }
            ],
            allowed_mentions: { parse: [] }
        },
        teams: {
            text: '**{{data.subject|"(no subject)"}}** from {{data.from}}'
        },
        flat: {
            event: '{{event}}',
            account: '{{account}}',
            messageId: '{{data.id}}',
            from: '{{data.from.address}}',
            to: '{{data.to.address}}',
            subject: '{{data.subject}}',
            receivedAt: '{{date}}'
        }
    };

    const init = () => {
        const form = document.querySelector('form[data-filter-test-url]');
        const rows = document.getElementById('condition-rows');
        const rowTemplate = document.getElementById('condition-row-template');
        if (!form || !rows || !rowTemplate) {
            return;
        }

        // Condition rows. A valueless test (is set, is not set) hides the values and the case
        // choice; the inputs stay in the form so every row still posts all four fields
        let nextIndex = rows.querySelectorAll('.condition-row').length;

        const syncRow = row => {
            const select = row.querySelector('.condition-op');
            // the server marks the tests that take no values (VALUELESS_OPS)
            const valueless = !!select.selectedOptions[0] && select.selectedOptions[0].dataset.valueless === 'true';
            // app.tailwind.css hides the values and the letter case of a valueless row
            row.toggleAttribute('data-valueless', valueless);
        };

        // every row is a group named by its position, so a screen reader tells "Field" of condition 2 from that of
        // condition 1; renumbered whenever a row comes or goes. With no rows left the list hides and
        // the "no conditions" line shows instead
        const emptyNote = document.getElementById('condition-empty');
        const numberRows = () => {
            const all = rows.querySelectorAll('.condition-row');
            all.forEach((row, i) => row.setAttribute('aria-label', `Condition ${i + 1}`));
            rows.classList.toggle('hidden', !all.length);
            if (emptyNote) {
                emptyNote.classList.toggle('hidden', !!all.length);
            }
        };
        numberRows();

        const addRow = () => {
            const fragment = rowTemplate.content.cloneNode(true);
            const index = String(nextIndex++);
            for (const element of fragment.querySelectorAll('[id], [for]')) {
                for (const attr of ['id', 'for']) {
                    if (element.hasAttribute(attr)) {
                        element.setAttribute(attr, element.getAttribute(attr).replace('__INDEX__', index));
                    }
                }
            }
            const row = fragment.querySelector('.condition-row');
            rows.appendChild(fragment);
            numberRows();
            row.querySelector('input[name="conditionField"]').focus();
        };

        rows.addEventListener('change', e => {
            if (e.target.classList.contains('condition-op')) {
                syncRow(e.target.closest('.condition-row'));
            }
        });

        const addButton = document.getElementById('condition-add');
        rows.addEventListener('click', e => {
            const button = e.target.closest('.condition-remove');
            if (!button) {
                return;
            }
            e.preventDefault();
            // no conditions is a valid filter (every event passes), so the last row goes too and
            // focus moves to the add button rather than being lost with the row
            button.closest('.condition-row').remove();
            numberRows();
            if (!rows.querySelector('.condition-row') && addButton) {
                addButton.focus();
            }
        });

        if (addButton) {
            addButton.addEventListener('click', e => {
                e.preventDefault();
                addRow();
            });
        }

        // The two radio groups that show one section each: how the route picks events (the
        // ACE editors were laid out while hidden, so they measure again once shown) and what a
        // code-free route sends
        const switchSections = (radioClass, sectionClass, prefix, fallback, onShow) => {
            const sync = () => {
                const checked = document.querySelector(`.${radioClass}:checked`);
                const mode = checked ? checked.value : fallback;
                for (const section of document.querySelectorAll(`.${sectionClass}`)) {
                    section.classList.toggle('hidden', section.id !== `${prefix}${mode}`);
                }
                return mode;
            };
            const show = () => {
                const mode = sync();
                if (onShow) {
                    onShow(mode);
                }
            };
            const radios = document.querySelectorAll(`.${radioClass}`);
            for (const radio of radios) {
                radio.addEventListener('change', show);
            }
            // Sync now and again at pageshow: a choice made before this runs (a quick click) or
            // restored by the browser on Back fires no change event, and Chromium restores the
            // form after DOMContentLoaded, so syncing only here left the server-rendered section
            // showing beside the restored choice. pageshow fires after the restore, on a normal
            // load and on one from the back-forward cache alike. Only the later call runs onShow:
            // the editors it resizes are set up by the page's own script, after this one
            if (radios.length) {
                sync();
                window.addEventListener('pageshow', show);
            }
        };
        switchSections('route-mode-radio', 'route-mode-section', 'route-mode-', 'filter', mode => {
            if (mode === 'scripts' && window.ace) {
                for (const id of ['editor-fn', 'editor-map', 'editor-map-preview']) {
                    if (document.getElementById(id)) {
                        window.ace.edit(id).resize();
                    }
                }
            }
        });
        switchSections('output-mode-radio', 'output-mode-section', 'output-', 'payload');

        // Template examples
        const templateField = document.getElementById('filterTemplate');
        for (const link of document.querySelectorAll('.template-example')) {
            link.addEventListener('click', e => {
                e.preventDefault();
                const example = TEMPLATE_EXAMPLES[link.dataset.example];
                if (!example || !templateField) {
                    return;
                }
                if (templateField.value.trim() && !window.confirm('Replace the current JSON body with this example?')) {
                    return;
                }
                templateField.value = JSON.stringify(example, null, 2);
                templateField.focus();
            });
        }

        // The filter test
        const eventSelect = document.getElementById('filter-test-event');
        const payloadField = document.getElementById('filter-test-payload');
        const runButton = document.getElementById('filter-test-run');
        const examplesInput = document.getElementById('filter-test-examples');
        let examples = [];
        try {
            examples = JSON.parse((examplesInput && examplesInput.value) || '[]');
        } catch (err) {
            examples = [];
        }

        const fillPayload = () => {
            const example = examples.find(entry => entry.key === eventSelect.value);
            if (example && payloadField) {
                payloadField.value = JSON.stringify(example.content, null, 2);
            }
        };
        if (eventSelect && payloadField) {
            eventSelect.addEventListener('change', fillPayload);
            fillPayload();
        }

        // The form as the server reads it: repeated names become lists
        const formValues = () => {
            const values = {};
            for (const [key, value] of new FormData(form)) {
                if (key === 'crumb') {
                    continue;
                }
                if (Object.hasOwn(values, key)) {
                    values[key] = [].concat(values[key], value);
                } else {
                    values[key] = value;
                }
            }
            return values;
        };

        const resultBox = document.getElementById('filter-test-result');
        const verdict = document.getElementById('filter-test-verdict');
        const bodyBox = document.getElementById('filter-test-body');

        // Posting a tested body to the target URL. Only the route form has it: the AI page runs
        // the same filter test and has nowhere to send
        const sendBox = document.getElementById('filter-test-send');
        const sendButton = document.getElementById('filter-test-send-btn');
        const sendResult = document.getElementById('filter-test-send-result');
        let testedBody = null;

        const showSendResult = (text, tone) => {
            sendResult.classList.remove('text-success', 'text-error', 'text-base-content/70');
            sendResult.classList.add(tone);
            sendResult.textContent = text;
        };

        const showResult = data => {
            resultBox.classList.remove('hidden');
            verdict.classList.remove('text-success', 'text-error', 'text-base-content/70');
            bodyBox.classList.add('hidden');
            if (sendBox) {
                // a new verdict: whatever was sent before was another body
                sendBox.classList.add('hidden');
                showSendResult('', 'text-base-content/70');
                testedBody = null;
            }
            if (data.error) {
                verdict.textContent = data.error;
                verdict.classList.add('text-error');
                return;
            }
            if (!data.matches) {
                verdict.textContent = data.reason ? `Not sent: ${data.reason}.` : 'Not sent: the filter does not select this event.';
                verdict.classList.add('text-base-content/70');
                return;
            }
            verdict.textContent = data.verdict || 'Sent.';
            verdict.classList.add('text-success');
            if (Object.hasOwn(data, 'body')) {
                bodyBox.textContent = JSON.stringify(data.body, null, 2);
                bodyBox.classList.remove('hidden');
                if (sendBox && form.dataset.sendTestUrl) {
                    testedBody = JSON.stringify(data.body);
                    sendBox.classList.remove('hidden');
                }
            }
        };

        if (sendButton) {
            sendButton.addEventListener('click', e => {
                e.preventDefault();
                const target = document.getElementById('inputTargetUrl');
                const webhooks = target ? target.value.trim() : '';
                if (!webhooks) {
                    showSendResult('Enter the target URL first.', 'text-error');
                    target.focus();
                    return;
                }
                const headers = document.getElementById('customHeaders');
                showSendResult('', 'text-base-content/70');
                // waits for the target to answer; a second click would deliver the body twice
                window.uiBusyAction(sendButton, () =>
                    window
                        .uiPostJson(form.dataset.sendTestUrl, { webhooks, customHeaders: headers ? headers.value.trim() : '', payload: testedBody })
                        .then(data => {
                            if (data.success) {
                                showSendResult(`Delivered, the target answered in ${data.duration} ms.`, 'text-success');
                                return;
                            }
                            const status = data.statusCode ? `HTTP ${data.statusCode}: ` : '';
                            showSendResult(`Not delivered. ${status}${data.error || 'The request failed'}`, 'text-error');
                        })
                        .catch(err => showSendResult(`Not delivered. ${err.message}`, 'text-error'))
                );
            });
        }

        if (runButton) {
            runButton.addEventListener('click', e => {
                e.preventDefault();
                window.uiBusyAction(runButton, () =>
                    window
                        .uiPostJson(form.dataset.filterTestUrl, Object.assign(formValues(), { samplePayload: payloadField.value }))
                        .then(showResult)
                        .catch(err => showResult({ error: `The test could not run: ${err.message}` }))
                );
            });
        }
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
