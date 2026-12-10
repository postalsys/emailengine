'use strict';

// Rebuild safe re-render values from the SAME schema that validated the submission: convert coerces the
// tri-state TLS/disabled checkboxes to real booleans (so {{#if values.X}} cannot re-check a box from the
// string 'false'), and stripUnknown drops unexpected / prototype keys (and the appPassword_* hint fields)
// before they can reach the unescaped template sinks. Keys that FAILED validation are dropped too: Joi
// keeps the raw submitted value for a failed coercion (e.g. the string 'no' for a tri-state boolean, or
// an array from duplicated form fields), and rendering that raw value would re-check a cleared checkbox
// or corrupt the hidden data/sig inputs - a failed key re-renders empty instead. The named secret fields
// are then dropped so a plaintext credential is never echoed back into the HTML. `value` is null when
// request.payload is null (a bodyless POST), so fall back to {} before mutating.
// A free-text field the visitor typed (keepTyped) keeps a failed value when it is a plain string,
// so a rejected email address is there to correct rather than to type again; the escaping template
// renders it as text, and only the fields named are kept.
const rebuildFormValues = (schema, payload, secretFields, keepTyped) => {
    const { value, error } = schema.validate(payload, { convert: true, stripUnknown: true, abortEarly: false });
    const values = value || {};
    if (error && error.details) {
        for (let detail of error.details) {
            if (detail.path && detail.path.length) {
                const key = detail.path[0];
                if ((keepTyped || []).includes(key) && payload && typeof payload[key] === 'string') {
                    values[key] = payload[key];
                } else {
                    delete values[key];
                }
            }
        }
    }
    for (let field of secretFields || []) {
        delete values[field];
    }
    return values;
};

module.exports = { rebuildFormValues };
