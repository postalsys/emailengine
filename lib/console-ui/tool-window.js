'use strict';

const { cm, StatusLine, Window } = require('textdesk');
const texts = require('./texts');

/**
 * A window of the console: it takes the whole screen below the menu bar, shows its own keys in the
 * status line, and closes with Esc. Subclasses put their views in, and handle their commands in
 * `actions`.
 */
class ToolWindow extends Window {
    /**
     * @param {Object} options
     * @param {string} options.title
     * @param {Array<[string, string]>} [options.keys] - Label and command of the items in the status line
     */
    constructor({ title, keys = [] }) {
        // Larger than any terminal, and therefore cut to the size of this one
        super({ title, width: 400, height: 200, x: 0, y: 0, resizable: false, movable: false, zoomable: false });
        this.setDesignSize(40, 13);
        this.wanted = { x: 0, y: 0, width: 400, height: 200 };
        this.status = new StatusLine().item(texts.status.help, cm.help);
        for (const [label, command] of keys) {
            this.status.item(label, command);
        }
        this.status.item(texts.status.close, cm.close);
        /** What the window does for each command, by name */
        this.actions = {};
    }

    onCommand(command, data) {
        const action = this.actions[command];
        if (action) {
            this.app.attempt(() => action(data));
            return true;
        }
        return super.onCommand(command, data);
    }

    onKey(event) {
        if (event.key === 'Esc') {
            this.close();
            return true;
        }
        return super.onKey(event);
    }

    /** Secrets are shown for one window at a time, not from here on */
    onDetach() {
        this.owner.hideSecrets();
        super.onDetach();
    }

    /** Opens the window and loads its content */
    async show(app) {
        this.owner = app;
        app.desktop.open(this);
        await this.load();
        return this;
    }

    /** Reads what the window shows. For subclasses */
    async load() {}
}

module.exports = { ToolWindow };
