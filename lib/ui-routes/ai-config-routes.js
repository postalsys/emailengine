'use strict';

// Admin UI routes of the AI page (/admin/config/ai): the settings form with the code-free filter
// of which emails go to the AI provider (lib/ai-filter.js, the form in ./ai-filter-form.js) and the
// deprecated filter script, the filter test, the prompt test and the model list refresh. Moved out
// of admin-config-routes.js when the code-free filter came in; registered from its init().

const Joi = require('joi');
const config = require('@zone-eu/wild-config');
const { parseMessage } = require('../parse-message');
const settings = require('../settings');
const consts = require('../consts');
const { redis } = require('../db');
const { getByteSize, getDuration, failAction, readEnvValue } = require('../tools');
const { llmPreProcess, buildSummaryInput, authenticationTrust } = require('../llm-pre-process');
const { decodeHeaders } = require('../utils/decode-headers');
const { settingsSchema } = require('../schemas');
const { getExampleDocumentsPayloads } = require('./route-helpers');
const { accountPickerSelections } = require('./filter-account-selections');
const { getOpenAiModels, reasoningEffortOptions, aiPageSchema, aiFieldSchema, aiFieldValues, aiFieldStrings } = require('./ai-options');
const { aiFilterFormSchema, aiFilterFromForm, aiFilterFormValues, aiFilterViewContext } = require('./ai-filter-form');
const { compileAiFilter, hasAiFilter } = require('../ai-filter');
const { SCRIPT_ROUTES_REMOVAL_LABEL, reportPreProcessingScript } = require('../deprecations');
const { DEFAULT_INSTRUCTIONS, DEFAULT_MODEL, DEFAULT_MAX_TOKENS } = require('@postalsys/email-ai-tools');
const { registerSettingsPage } = require('./settings-page');

const { REDIS_PREFIX, DEFAULT_MAX_BODY_SIZE, DEFAULT_MAX_PAYLOAD_TIMEOUT } = consts;

const MAX_BODY_SIZE = getByteSize(readEnvValue('EENGINE_MAX_BODY_SIZE') || config.api.maxBodySize) || DEFAULT_MAX_BODY_SIZE;
const MAX_PAYLOAD_TIMEOUT = getDuration(readEnvValue('EENGINE_MAX_PAYLOAD_TIMEOUT') || config.api.maxPayloadTimeout) || DEFAULT_MAX_PAYLOAD_TIMEOUT;

async function getAiErrorLog() {
    return ((await llmPreProcess.getErrorLog()) || []).map(entry => {
        if (entry.error && typeof entry.error === 'string') {
            entry.error = entry.error
                .replace(/\r?\n/g, '\n')
                .replace(/^\s+at\s+.*$/gm, '')
                .replace(/\n+/g, '\n')
                .trim()
                .replace(/(evalmachine.<anonymous>:)(\d+)/, (o, p, n) => p + (Number(n) - 1));
        }
        return entry;
    });
}

async function getOpenAiError(gt) {
    let openAiError = await redis.get(`${REDIS_PREFIX}:openai:error`);
    if (openAiError) {
        try {
            openAiError = JSON.parse(openAiError);
            switch (openAiError.code) {
                case 'invalid_api_key':
                    openAiError.message = gt.gettext('Invalid API key for OpenAI');
                    break;
            }
        } catch (err) {
            openAiError = null;
        }
    }
    return openAiError;
}

function registerConfigAiPage(server) {
    registerSettingsPage(server, {
        path: '/admin/config/ai',
        view: 'config/ai',
        pageTitle: 'AI processing',
        menuKey: 'menuConfigAi',
        schema: aiPageSchema(),

        async loadValues() {
            const stored = await settings.getMulti('generateEmailSummary', 'openAiPreProcessingFilter', 'openAiPreProcessingFn', ...consts.AI_SETTING_KEYS);
            const script = (stored.openAiPreProcessingFn || '').toString();

            const values = Object.assign(
                {
                    generateEmailSummary: stored.generateEmailSummary || false,
                    // Conditions is always where the page opens: the deprecated script stays one
                    // click away while it is stored, and the page says what saving does to it
                    filterMode: 'filter',
                    contentFnJson: JSON.stringify(script)
                },
                aiFilterFormValues(hasAiFilter(stored.openAiPreProcessingFilter) ? stored.openAiPreProcessingFilter : null),
                aiFieldStrings(stored)
            );

            if (!values.openAiPrompt.trim()) {
                values.openAiPrompt = DEFAULT_INSTRUCTIONS;
            }

            return values;
        },

        async viewContext(request, values) {
            const stored = await settings.getMulti('openAiPreProcessingFn', 'openAiAPIKey', 'scriptEnv');
            const storedScript = (stored.openAiPreProcessingFn || '').toString().trim();
            // a failed save re-renders the raw posted form, which joi has not normalized
            const filterMode = values.filterMode === 'script' ? 'script' : 'filter';
            const examples = await getExampleDocumentsPayloads();
            return {
                errorLog: await getAiErrorLog(),
                defaultPromptJson: JSON.stringify({ prompt: DEFAULT_INSTRUCTIONS }),
                aiDefaults: { model: DEFAULT_MODEL, maxTokens: DEFAULT_MAX_TOKENS },

                hasOpenAiAPIKey: !!stored.openAiAPIKey,
                openAiError: await getOpenAiError(request.app.gt),
                openAiModels: await getOpenAiModels(values.openAiModel),
                reasoningEffortOptions: reasoningEffortOptions(values.openAiReasoningEffort),

                // The deprecated script is offered only while one is stored, so nobody starts a new one
                hasFilterScript: !!storedScript || filterMode === 'script',
                filterModeFilter: filterMode === 'filter',
                filterModeScript: filterMode === 'script',
                scriptRemovalLabel: SCRIPT_ROUTES_REMOVAL_LABEL,
                ...aiFilterViewContext(values),
                selectedAccounts: await accountPickerSelections(values.filterAccounts, request.logger),

                scriptEnvJson: JSON.stringify(stored.scriptEnv || '{}'),
                examplePayloadOptions: examples.map(entry => ({ key: entry.key, name: entry.name })),
                examplePayloadsJson: JSON.stringify(examples)
            };
        },

        async applySettings(request) {
            const data = Object.assign({ generateEmailSummary: request.payload.generateEmailSummary }, aiFieldValues(request.payload));

            if (request.payload.filterMode === 'script') {
                let contentFn;
                try {
                    if (request.payload.contentFnJson === '') {
                        contentFn = null;
                    } else {
                        contentFn = JSON.parse(request.payload.contentFnJson);
                        if (typeof contentFn !== 'string') {
                            throw new Error('Invalid Format');
                        }
                    }
                } catch (err) {
                    err.details = {
                        contentFnJson: 'Invalid JSON'
                    };
                    throw err;
                }
                data.openAiPreProcessingFilter = null;
                data.openAiPreProcessingFn = contentFn;
                if (contentFn && contentFn.trim()) {
                    reportPreProcessingScript('write');
                }
            } else {
                // Saving conditions retires the script: the two never stay stored side by side
                data.openAiPreProcessingFilter = aiFilterFromForm(request.payload);
                data.openAiPreProcessingFn = '';
            }

            // the built-in instructions are not stored, so an upgrade that changes them takes effect
            if (!data.openAiPrompt.trim() || data.openAiPrompt.trim() === DEFAULT_INSTRUCTIONS.trim()) {
                data.openAiPrompt = '';
            }

            if (typeof request.payload.openAiAPIKey === 'string') {
                data.openAiAPIKey = request.payload.openAiAPIKey;
            }

            // per-key set(), not setMulti: writing the handler's keys bumps the
            // openAiSettingsVersion counter and a truthy generateEmailSummary
            // force-enables notifyText - side effects that setMulti skips
            for (let key of Object.keys(data)) {
                await settings.set(key, data[key]);
            }
        }
    });
}

// Runs the page's code-free filter against a sample message, for the "Test the filter" panel. The
// same parse (aiFilterFromForm) and evaluation (compileAiFilter) a saved filter goes through, so
// the verdict is the sync path's verdict. Nothing is stored and nothing is sent
function registerPostConfigAiTestFilter(server) {
    server.route({
        method: 'POST',
        path: '/admin/config/ai/test-filter',
        async handler(request) {
            let filter;
            try {
                filter = aiFilterFromForm(request.payload);
            } catch (err) {
                const message = err.details ? Object.values(err.details)[0] : err.message;
                return { error: `Fix the filter first: ${message}` };
            }

            let message;
            try {
                message = JSON.parse(request.payload.samplePayload || '');
            } catch (err) {
                return { error: `The email data is not valid JSON: ${err.message}` };
            }
            if (!message || typeof message !== 'object' || Array.isArray(message)) {
                return { error: 'The email data must be a JSON object' };
            }

            const reason = compileAiFilter(filter || {}).explain(message);
            if (reason) {
                return { matches: false, reason };
            }
            return { matches: true, verdict: 'Sent. This email goes to the AI provider.' };
        },
        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                async failAction(request, h, err) {
                    return h.response({ error: `The test could not run: ${err.message}` }).takeover();
                },

                payload: Joi.object({
                    ...aiFilterFormSchema,
                    samplePayload: Joi.string()
                        .max(1024 * 1024)
                        .allow('')
                        .description('The email to test the filter with, as JSON')
                })
            }
        }
    });
}

function registerPostConfigAiTestPrompt(server, args) {
    const { call } = args;

    server.route({
        method: 'POST',
        path: '/admin/config/ai/test-prompt',
        async handler(request) {
            try {
                request.logger.info({ msg: 'Prompt test' });

                const raw = Buffer.from(request.payload.emailFile, 'base64');
                const parsed = await parseMessage(raw);

                // the same input the sync path builds, from a message in the shape it has there
                const headers = decodeHeaders(raw);
                const message = buildSummaryInput({
                    subject: parsed.subject,
                    from: parsed.from?.value?.[0],
                    date: parsed.date,
                    headers,
                    attachments: parsed.attachments,
                    text: { plain: parsed.text, html: parsed.html }
                });

                const response = await call({
                    cmd: 'generateSummary',
                    data: {
                        message,
                        // a file belongs to no account, so no server's verdict is trusted
                        trust: authenticationTrust(null, headers),
                        // the form's values as shown, so the test runs with what the page shows
                        options: Object.assign({ openAiAPIKey: request.payload.openAiAPIKey }, aiFieldValues(request.payload))
                    },
                    timeout: consts.AI_REQUEST_TIMEOUT
                });

                return { success: true, response };
            } catch (err) {
                request.logger.error({ msg: 'Failed to test prompt', err });
                return { success: false, error: err.message };
            }
        },
        options: {
            payload: {
                maxBytes: MAX_BODY_SIZE,
                timeout: MAX_PAYLOAD_TIMEOUT
            },
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                failAction,

                payload: Joi.object(
                    Object.assign(
                        {
                            emailFile: Joi.string().base64({ paddingRequired: false }).required(),
                            openAiAPIKey: settingsSchema.openAiAPIKey.empty('')
                        },
                        aiFieldSchema()
                    )
                )
            }
        }
    });
}

function registerPostConfigAiReloadModels(server, args) {
    const { call } = args;

    server.route({
        method: 'POST',
        path: '/admin/config/ai/reload-models',
        async handler(request) {
            try {
                request.logger.info({ msg: 'Reload models' });

                // without a key in the form the stored key is used, and then the URL has to be the
                // stored one as well; aiRequestOptions() in server.js refuses the other case
                const { models } = await call({
                    cmd: 'openAiListModels',
                    data: {
                        options: {
                            openAiAPIKey: request.payload.openAiAPIKey,
                            openAiAPIUrl: request.payload.openAiAPIUrl
                        }
                    },
                    timeout: consts.AI_REQUEST_TIMEOUT
                });

                if (models && models.length) {
                    await settings.set('openAiModels', models);
                }

                // the list as the page first got it, "Default" and the stored model included
                return { success: true, models: await getOpenAiModels(request.payload.openAiModel) };
            } catch (err) {
                request.logger.warn({ msg: 'Failed to reload OpenAI models', err });
                return {
                    success: false,
                    error: err.message
                };
            }
        },
        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                failAction,

                payload: Joi.object({
                    openAiAPIKey: settingsSchema.openAiAPIKey.empty(''),
                    openAiAPIUrl: settingsSchema.openAiAPIUrl.default(''),
                    openAiModel: settingsSchema.openAiModel.default('')
                })
            }
        }
    });
}

function init(args) {
    const { server } = args;

    registerConfigAiPage(server);
    registerPostConfigAiTestPrompt(server, args);
    registerPostConfigAiTestFilter(server);
    registerPostConfigAiReloadModels(server, args);
}

module.exports = init;
