'use strict';

// A Handlebars environment with the admin view helpers and every partial registered, for tests that
// render the real templates. Its own environment rather than the require('handlebars') singleton,
// so registering ~45 partials here cannot reach another test file.

const fs = require('node:fs');
const pathlib = require('node:path');
const handlebars = require('handlebars');

const { listFiles } = require('./list-files');
const { registerHandlebarsHelpers } = require('../../lib/handlebars-helpers');

const VIEWS_DIR = pathlib.join(__dirname, '..', '..', 'views');
const PARTIALS_DIR = pathlib.join(VIEWS_DIR, 'partials');

const hbs = handlebars.create();

/**
 * Registers the admin view helpers and every partial under views/partials on a Handlebars instance,
 * as workers/api.js and vision do in a running server. A route's compiled fragment (compiledFragments
 * in lib/ui-routes/route-helpers.js) resolves both on the require('handlebars') singleton at render
 * time, so a test calling such a handler registers them there.
 * @param {Object} instance - a Handlebars environment
 */
function registerViewEnvironment(instance) {
    registerHandlebarsHelpers(instance, { gt: { gettext: s => s, ngettext: (a, b, n) => (n === 1 ? a : b) } });
    for (const file of listFiles(PARTIALS_DIR, '.hbs')) {
        const name = pathlib
            .relative(PARTIALS_DIR, file)
            .replace(/\.hbs$/, '')
            .split(pathlib.sep)
            .join('/');
        instance.registerPartial(name, fs.readFileSync(file, 'utf-8'));
    }
}

registerViewEnvironment(hbs);

/**
 * @param {string} view - template path relative to views/, e.g. 'partials/oauth_form.hbs'
 * @returns {Function} the compiled template
 */
function compileView(view) {
    return hbs.compile(fs.readFileSync(pathlib.join(VIEWS_DIR, view), 'utf-8'));
}

/**
 * For a block partial, which renders only from a template that calls it
 * @param {string} source - template source, e.g. '{{#> ui/card}}body{{/ui/card}}'
 * @returns {Function} the compiled template
 */
function compileTemplate(source) {
    return hbs.compile(source);
}

module.exports = { compileView, compileTemplate, registerViewEnvironment };
