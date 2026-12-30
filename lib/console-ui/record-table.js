'use strict';

// A table in which records are chosen with a mark, shared by the export and the accounts

const { Table } = require('textdesk');

const MARK = { chosen: '[X]', needed: '[!]', none: '[ ]' };
const MARK_TONES = { [MARK.chosen]: 'strong', [MARK.needed]: 'warning', [MARK.none]: 'neutral' };

// Lists use F7 for their filter. The export uses it for something else, as its status line says
const withoutF7 = Base =>
    class extends Base {
        onKey(event) {
            return event.key === 'F7' ? false : super.onKey(event);
        }
    };

class RecordTable extends withoutF7(Table) {
    get filter() {
        return super.filter;
    }

    // The table of textdesk 1.1.0 keeps the column widths of the rows it showed before, and does not
    // tell that another row is the current one
    set filter(text) {
        super.filter = text;
        this.layout();
        this.rowChanged();
    }

    /** The rows the filter leaves */
    get listed() {
        const wanted = this.filter.toLowerCase();
        return this.rows.filter(row =>
            this.columns.some(({ key }) =>
                String(row[key] || '')
                    .toLowerCase()
                    .includes(wanted)
            )
        );
    }
}

module.exports = { MARK, MARK_TONES, withoutF7, RecordTable };
