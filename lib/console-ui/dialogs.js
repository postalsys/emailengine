'use strict';

// What several tasks of the console ask in the same way

const { typedConfirm } = require('textdesk');

/** Asks for a typed word before anything dangerous */
const confirmWith = (app, text, words) => typedConfirm(app, text, { word: words.word, button: words.button, tone: 'problem' });

/** Makes a form refuse to close while two fields differ */
function requireSame(form, first, second, message) {
    form.field(second).validate = () => (form.values[first] === form.values[second] ? null : message);
    return form;
}

module.exports = { confirmWith, requireSame };
