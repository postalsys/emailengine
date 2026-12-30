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
        this.setKeys(keys);
        /** What the window does for each command, by name */
        this.actions = {};
    }

    /**
     * The keys of the window in the status line. Esc comes before them, where a narrow terminal cuts nothing off
     * @param {Array<[string, string]>} keys - Label and command
     */
    setKeys(keys) {
        const line = new StatusLine().item(texts.status.help, cm.help).item(texts.status.close, cm.close);
        for (const [label, command] of keys) {
            line.item(label, command);
        }
        if (this.status) {
            this.status.items.splice(0, Infinity, ...line.items);
            this.invalidate();
        } else {
            this.status = line;
        }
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

    /** Reads what the window shows. For subclasses. One that is stopped by the user closes the window: what is there would be old, or nothing */
    async load() {}
}

module.exports = { ToolWindow };
