'use strict';

const Joi = require('joi');
const { OAUTH_PROVIDERS, oauth2ProviderData } = require('../oauth2-apps');
const { formBoolean, googleProjectIdSchema } = require('../schemas');
const { ACCESS_LEVELS } = require('../pim/scopes');
const { compiledFragments } = require('./route-helpers');
const { scopesPreviewContext } = require('./oauth-form-context');
const { mailAccessSchema } = require('../oauth/access-levels');

// POST /admin/config/oauth/scopes-preview: the Access card of the OAuth2 app form, re-rendered as the
// form changes (static/js/oauth-access.js copies its [data-live] parts into the form's card). What the
// app being created or edited will request and have to be granted at the provider, from the same
// appPermissions() its page uses. Derived from the
// posted fields alone: nothing is read or stored. Registered by oauth-config-routes.js, which owns
// the Azure cloud list the cloud field is checked against
function registerPostConfigOauthScopesPreview(server, { clouds }) {
    const accessLevel = Joi.string()
        .empty('')
        .valid(...ACCESS_LEVELS);
    server.route({
        method: 'POST',
        path: '/admin/config/oauth/scopes-preview',
        async handler(request) {
            const values = request.payload;
            const { permissions, guideUrl } = scopesPreviewContext(values, oauth2ProviderData(values.provider));
            return { html: permissions ? compiledFragments.oauthAccess({ permissions, guideUrl, actionCreate: values.actionCreate }) : '' };
        },
        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                async failAction(request, h) {
                    return h.response({ error: 'Invalid request' }).code(400).takeover();
                },

                payload: Joi.object({
                    crumb: Joi.string().optional(),
                    provider: Joi.string()
                        .valid(...Object.keys(OAUTH_PROVIDERS))
                        .required(),
                    baseScopes: Joi.string().empty('').valid('imap', 'api', 'pubsub'),
                    cloud: Joi.string()
                        .empty('')
                        .valid(...clouds),
                    calendarAccess: accessLevel,
                    contactsAccess: accessLevel,
                    tasksAccess: accessLevel,
                    mailAccess: mailAccessSchema,
                    extraScopes: Joi.string()
                        .allow('')
                        .max(10 * 1024),
                    skipScopes: Joi.string()
                        .allow('')
                        .max(10 * 1024),
                    // a value still being typed is left out rather than refused
                    googleProjectId: googleProjectIdSchema.allow('').failover(''),
                    serviceClient: Joi.string().allow('').max(256),
                    authMethod: Joi.string().allow('').max(64),
                    actionCreate: formBoolean().default(false)
                })
            }
        }
    });
}

module.exports = { registerPostConfigOauthScopesPreview };
