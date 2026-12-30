'use strict';

// The thin index of calendar and contacts sync: per collection, one short fingerprint per item,
// and the provider cursor. Content is never stored here - it is read live, as with mail. The index
// is what tells a new item from a changed one (neither Graph delta nor a Google sync token says),
// and it is what a deletion is reported from.
//
// Every key sits under `iam:<account>:`, so deleting the account clears it with the account's
// other keys (Account.deleteOwnAccountKeys()).

const crypto = require('crypto');
const { REDIS_PREFIX } = require('../consts');

const hashOf = value => crypto.createHash('sha1').update(String(value)).digest('hex').slice(0, 20);

class PimIndex {
    /**
     * @param {Object} redis
     * @param {string} account
     */
    constructor(redis, account) {
        this.redis = redis;
        this.account = account;
        this.base = `${REDIS_PREFIX}iam:${account}:pim`;
    }

    itemsKey(feature, collection) {
        return `${this.base}:i:${feature}:${hashOf(collection)}`;
    }

    get stateKey() {
        return `${this.base}:s`;
    }

    collectionsKey(feature) {
        return `${this.base}:c:${feature}`;
    }

    get statusKey() {
        return `${this.base}:st`;
    }

    async getItems(feature, collection) {
        const raw = await this.redis.hgetall(this.itemsKey(feature, collection));
        const items = new Map();
        for (const [id, value] of Object.entries(raw || {})) {
            try {
                items.set(id, JSON.parse(value));
            } catch {
                // a damaged entry is dropped, the next sync writes it again
            }
        }
        return items;
    }

    async getItem(feature, collection, id) {
        const value = await this.redis.hget(this.itemsKey(feature, collection), id);
        return value ? JSON.parse(value) : null;
    }

    async putItems(feature, collection, entries) {
        if (!entries.length) {
            return;
        }
        const key = this.itemsKey(feature, collection);
        await this.redis.hset(key, ...entries.flatMap(([id, fingerprint]) => [id, JSON.stringify(fingerprint)]));
    }

    async removeItems(feature, collection, ids) {
        if (!ids.length) {
            return;
        }
        await this.redis.hdel(this.itemsKey(feature, collection), ...ids);
    }

    async countItems(feature, collections) {
        const counts = await Promise.all(collections.map(collection => this.redis.hlen(this.itemsKey(feature, collection))));
        return counts.reduce((total, count) => total + count, 0);
    }

    async getState(feature, collection) {
        const value = await this.redis.hget(this.stateKey, `${feature}:${collection}`);
        return value ? JSON.parse(value) : null;
    }

    async setState(feature, collection, state) {
        await this.redis.hset(this.stateKey, `${feature}:${collection}`, JSON.stringify(state));
    }

    async clearState(feature, collection) {
        await this.redis.hdel(this.stateKey, `${feature}:${collection}`);
    }

    async getCollections(feature) {
        const raw = await this.redis.hgetall(this.collectionsKey(feature));
        return new Map(Object.entries(raw || {}).map(([id, value]) => [id, JSON.parse(value)]));
    }

    async setCollections(feature, collections) {
        const key = this.collectionsKey(feature);
        const multi = this.redis.multi().del(key);
        if (collections.length) {
            multi.hset(key, ...collections.flatMap(entry => [entry.id, JSON.stringify({ name: entry.name })]));
        }
        await multi.exec();
    }

    /**
     * Drops everything stored for one collection: its items and its cursor
     */
    async dropCollection(feature, collection) {
        await this.redis.multi().del(this.itemsKey(feature, collection)).hdel(this.stateKey, `${feature}:${collection}`).exec();
    }

    /**
     * Drops everything stored for a feature, when its sync is switched off
     */
    async dropFeature(feature) {
        const collections = await this.getCollections(feature);
        const multi = this.redis.multi().del(this.collectionsKey(feature));
        for (const id of collections.keys()) {
            multi.del(this.itemsKey(feature, id)).hdel(this.stateKey, `${feature}:${id}`);
        }
        multi.hdel(this.statusKey, feature);
        await multi.exec();
    }

    /**
     * Drops everything stored for the account, for an id that is registered anew
     */
    async clear() {
        const keys = [this.stateKey, this.statusKey, `${this.base}:dav`];
        const stateFields = await this.redis.hkeys(this.stateKey);
        for (const feature of ['calendar', 'contacts', 'tasks']) {
            const head = `${feature}:`;
            const synced = stateFields.filter(field => field.startsWith(head)).map(field => field.slice(head.length));
            const listed = await this.redis.hkeys(this.collectionsKey(feature));
            keys.push(this.collectionsKey(feature), ...[...listed, ...synced].map(id => this.itemsKey(feature, id)));
        }
        await this.redis.unlink(...keys);
    }

    /**
     * Ties the index to the mailbox it describes. When the account came to read another one, what is
     * stored belongs to somebody else: it goes, and the next round starts over without reporting it
     * @param {string} owner - names the mailbox
     * @param {boolean} [distrust] - drop an index that names no owner, written before this was recorded
     */
    async claim(owner, distrust) {
        const value = hashOf(owner);
        const stored = await this.redis.hget(this.statusKey, 'owner');
        if (stored === value) {
            return;
        }
        if (stored || distrust) {
            await this.clear();
        }
        await this.redis.hset(this.statusKey, 'owner', value);
    }

    async getStatus(feature) {
        const value = await this.redis.hget(this.statusKey, feature);
        return value ? JSON.parse(value) : null;
    }

    async setStatus(feature, status) {
        await this.redis.hset(this.statusKey, feature, JSON.stringify(Object.assign({ updated: new Date().toISOString() }, status)));
    }
}

/**
 * The fingerprint an event is compared by, and what a deletion is reported with
 * @param {Object} event
 * @returns {Object}
 */
function eventFingerprint(event) {
    return {
        v: event.etag || event.updated || null,
        type: event.type,
        seriesId: event.seriesId || undefined,
        uid: event.uid || undefined,
        title: event.title ? String(event.title).slice(0, 200) : undefined,
        start: event.start || undefined,
        recurrenceId: event.recurrenceId || undefined
    };
}

/**
 * The fingerprint a contact is compared by
 * @param {Object} contact
 * @returns {Object}
 */
function contactFingerprint(contact) {
    const name = contact.name || {};
    const fallback = [name.given, name.family].filter(Boolean).join(' ');
    return {
        v: contact.etag || contact.updated || null,
        name: (name.full || fallback || ((contact.emails || [])[0] || {}).address || '').slice(0, 200) || undefined
    };
}

/**
 * The fingerprint a task is compared by, and what a deletion is reported with
 * @param {Object} task
 * @returns {Object}
 */
function taskFingerprint(task) {
    return { v: task.etag || task.updated || null, title: (task.title || '').slice(0, 200) || undefined };
}

module.exports = { PimIndex, eventFingerprint, contactFingerprint, taskFingerprint };
