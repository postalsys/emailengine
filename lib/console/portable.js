'use strict';

// Values as an export file carries them, and how two of them are compared. A file is JSON and may
// come from anywhere, so everything read from one passes assertSafeTree() before anything else looks
// at it.

const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_DEPTH = 32;

// The two types msgpack stores and JSON does not
const DATE_TAG = '$date';
const BUFFER_TAG = '$buffer';

const isPlainObject = value => !!value && typeof value === 'object' && !Array.isArray(value);

/**
 * An error with a code the callers of the console modules can act on
 * @param {string} message
 * @param {string} code
 * @returns {Error}
 */
function consoleError(message, code) {
    const err = new Error(message);
    err.code = code;
    return err;
}

/**
 * Refuses a parsed file that could reach Object.prototype, or that nests deeper than any export
 * @param {*} value
 * @param {number} [depth]
 */
function assertSafeTree(value, depth = 0) {
    if (!value || typeof value !== 'object') {
        return;
    }
    if (depth > MAX_DEPTH) {
        throw consoleError('The file is nested too deeply to be an EmailEngine export', 'InvalidFile');
    }
    for (const key of Object.keys(value)) {
        if (UNSAFE_KEYS.has(key)) {
            throw consoleError(`The file holds a field named "${key}", which no EmailEngine export has`, 'InvalidFile');
        }
        assertSafeTree(value[key], depth + 1);
    }
}

/**
 * A stored value in its JSON form. Undefined properties are left out
 * @param {*} value
 * @returns {*}
 */
function toPortable(value) {
    if (value instanceof Date) {
        return { [DATE_TAG]: isNaN(value) ? null : value.toISOString() };
    }
    if (Buffer.isBuffer(value)) {
        return { [BUFFER_TAG]: value.toString('base64') };
    }
    if (typeof value === 'bigint') {
        return Number(value);
    }
    if (Array.isArray(value)) {
        return value.map(entry => toPortable(entry === undefined ? null : entry));
    }
    if (isPlainObject(value)) {
        return Object.fromEntries(
            Object.keys(value)
                .filter(key => value[key] !== undefined)
                .map(key => [key, toPortable(value[key])])
        );
    }
    return value;
}

/**
 * The inverse of toPortable()
 * @param {*} value - Passed assertSafeTree()
 * @returns {*}
 */
function fromPortable(value) {
    if (Array.isArray(value)) {
        return value.map(fromPortable);
    }
    if (!isPlainObject(value)) {
        return value;
    }
    const keys = Object.keys(value);
    if (keys.length === 1 && keys[0] === DATE_TAG) {
        return new Date(value[DATE_TAG]);
    }
    if (keys.length === 1 && keys[0] === BUFFER_TAG) {
        return Buffer.from(String(value[BUFFER_TAG]), 'base64');
    }
    return Object.fromEntries(keys.map(key => [key, fromPortable(value[key])]));
}

/**
 * The leaves of an object by their dotted path. Arrays are leaves
 * @param {Object} value
 * @param {string} [prefix]
 * @param {Map<string, *>} [result]
 * @returns {Map<string, *>}
 */
function flatten(value, prefix = '', result = new Map()) {
    for (const key of Object.keys(value || {})) {
        const entry = value[key];
        // a dot inside a key must not read as nesting, or one field could stand in for another
        const name = key.replace(/[\\.]/g, '\\$&');
        const path = prefix ? `${prefix}.${name}` : name;
        if (isPlainObject(entry) && Object.keys(entry).length) {
            flatten(entry, path, result);
        } else if (entry !== undefined && entry !== null) {
            result.set(path, entry);
        }
    }
    return result;
}

// JSON with sorted keys, so two records compare by content
function canonical(value) {
    if (Array.isArray(value)) {
        return `[${value.map(canonical).join(',')}]`;
    }
    if (isPlainObject(value)) {
        return `{${Object.keys(value)
            .sort()
            .map(key => `${JSON.stringify(key)}:${canonical(value[key])}`)
            .join(',')}}`;
    }
    return JSON.stringify(value === undefined ? null : value);
}

/**
 * The fields two records differ in. A missing field and null are the same
 * @param {Object} current
 * @param {Object} incoming
 * @returns {Array<{field: string, current: *, incoming: *}>}
 */
function diffRecords(current, incoming) {
    const before = flatten(current);
    const after = flatten(incoming);
    return [...new Set([...before.keys(), ...after.keys()])]
        .filter(field => canonical(before.get(field)) !== canonical(after.get(field)))
        .map(field => ({ field, current: before.get(field) ?? null, incoming: after.get(field) ?? null }));
}

module.exports = { consoleError, assertSafeTree, toPortable, fromPortable, isPlainObject, canonical, diffRecords };
