'use strict';

// What several tasks of the console ask in the same way

const { cm, typedConfirm } = require('textdesk');

/** Asks for a typed word before anything dangerous */
const confirmWith = (app, text, words) => typedConfirm(app, text, { word: words.word, button: words.button, tone: 'problem' });

/** Makes a form refuse to close while two fields differ */
function requireSame(form, first, second, message) {
    form.field(second).validate = () => (form.values[first] === form.values[second] ? null : message);
    return form;
}

/** Makes the button of a form work only after a word is typed, for what can not be undone */
function requireWord(form, name, word) {
    const button = form.children.find(({ command }) => command === cm.ok);
    const field = form.field(name);
    button.disabled = true;
    field.onChange = value => {
        button.disabled = value.trim() !== word;
        form.invalidate();
    };
    return form;
}

module.exports = { confirmWith, requireSame, requireWord };
