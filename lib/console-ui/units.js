'use strict';

// Numbers for people. Apart from format.js, which needs the texts

const UNITS = ['B', 'KB', 'MB', 'GB', 'TB'];

/**
 * A size in the largest unit that keeps it above 1: "395 MB", "1.2 GB"
 * @param {number} size - In bytes
 * @returns {string}
 */
function bytes(size) {
    let value = Math.max(0, Number(size) || 0);
    let unit = 0;
    while (value >= 1024 && unit < UNITS.length - 1) {
        value /= 1024;
        unit++;
    }
    return `${value < 10 && unit ? value.toFixed(1).replace(/\.0$/, '') : Math.round(value)} ${UNITS[unit]}`;
}

module.exports = { bytes };
