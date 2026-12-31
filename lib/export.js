'use strict';

const { accountDataKey } = require('./redis-keys');
const os = require('os');
const crypto = require('crypto');
const fs = require('fs');
const pathlib = require('path');
const zlib = require('zlib');
const { pipeline } = require('stream');
const msgpack = require('./msgpack');
const { statusError } = require('./utils/status-error');
const { redis, exportQueue } = require('./db');
const settings = require('./settings');
const logger = require('./logger');
const getSecret = require('./get-secret');
const { escapeRedisGlob } = require('./tools');
const { readEnvValue } = require('./read-env-value');
const { ImapFlowErrorCode } = require('imapflow');

const {
    REDIS_PREFIX,
    DEFAULT_EXPORT_MAX_AGE,
    DEFAULT_EXPORT_MAX_CONCURRENT,
    DEFAULT_EXPORT_MAX_GLOBAL_CONCURRENT,
    DEFAULT_EXPORT_MAX_MESSAGE_SIZE,
    REDIS_BATCH_DELETE_SIZE
} = require('./consts');

const EXPORT_ID_PREFIX = 'exp_';
const ACTIVE_EXPORTS_KEY = `${REDIS_PREFIX}exp:active`;

// Atomically check concurrent limits AND add to active set if under limits.
// Eliminates TOCTOU race by combining check and add in a single operation.
const CONCURRENT_CHECK_AND_ADD_SCRIPT = `
local activeKey = KEYS[1]
local maxConcurrent = tonumber(ARGV[1])
local maxGlobal = tonumber(ARGV[2])
local accountPrefix = ARGV[3]
local activeEntry = ARGV[4]
local exportIdPrefix = ARGV[5]

local members = redis.call('SMEMBERS', activeKey)
local globalCount = #members

-- Check global limit first (faster)
if globalCount >= maxGlobal then
    return 0
end

-- Check per-account limit. The prefix alone is not enough: account ids may contain colons, so
-- "user:" is also a prefix of the account "user:sub" entries. Requiring the remainder to be the
-- export id (the id prefix and no further colon) anchors the match on the same boundary that
-- parseActiveEntry() splits on, so the limiter and the recovery scan agree on who owns an entry.
-- The id prefix arrives as an argument rather than being spelled out here, so that changing
-- EXPORT_ID_PREFIX can not leave this counting nothing and failing the limit OPEN in silence.
-- Matched with plain string.find (no patterns) so a prefix containing a Lua magic character
-- would not change the meaning of the comparison either.
local accountCount = 0
for _, member in ipairs(members) do
    if string.sub(member, 1, #accountPrefix) == accountPrefix then
        local remainder = string.sub(member, #accountPrefix + 1)
        if string.sub(remainder, 1, #exportIdPrefix) == exportIdPrefix and not string.find(remainder, ':', 1, true) then
            accountCount = accountCount + 1
        end
    end
end

if accountCount >= maxConcurrent then
    return 0
end

-- Under both limits - atomically add to active set
redis.call('SADD', activeKey, activeEntry)
return 1
`;

// The active-set membership encoding. Written by tryAddToActiveSet(), read back by
// markInterruptedAsFailed() and counted by CONCURRENT_CHECK_AND_ADD_SCRIPT - defined here once so
// the three can not disagree about where the account ends and the export id begins.
function buildActiveEntry(account, exportId) {
    return `${account}:${exportId}`;
}

// Account ids may contain colons, so split on the LAST ':exp_' - the export id is always the
// trailing ':exp_<hex>' segment.
function parseActiveEntry(entry) {
    const separatorIndex = entry.lastIndexOf(`:${EXPORT_ID_PREFIX}`);
    if (separatorIndex === -1) {
        return false;
    }
    const account = entry.substring(0, separatorIndex);
    const exportId = entry.substring(separatorIndex + 1);
    if (!account || !exportId) {
        return false;
    }
    return { account, exportId };
}

const EXPORT_FILE_EXTENSION = '.ndjson.gz';
const EXPORT_FILE_EXTENSION_ENCRYPTED = '.ndjson.gz.enc';
// The full name of an export file, as generateExportId() and exportFilePath() make it
const EXPORT_FILE_NAME = /^exp_[0-9a-f]{24}\.ndjson\.gz(?:\.enc)?$/;

/**
 * The file of an export, from its stored record.
 *
 * The file name is always derived from the export id, never taken from the record. `filePath` is
 * read back from Redis by the download and delete paths, and nothing but this module writes it,
 * but a path trusted only because it was stored is exactly the field a later bug, or write access
 * to Redis, would use to make the download route serve or the delete route unlink an arbitrary
 * file. Only the directory comes from the record, because the export directory setting can change
 * between an export and its download, and an older export still lives where it was written.
 *
 * @param {string} exportId - Export id the record belongs to
 * @param {Object} data - The export record as stored (`filePath`, `isEncrypted`)
 * @returns {string|null} The path of the export's own file, or null for a record that names none
 */
function exportFilePath(exportId, data) {
    if (!exportId || !data || typeof data.filePath !== 'string' || !data.filePath) {
        return null;
    }
    const extension = data.isEncrypted === '1' ? EXPORT_FILE_EXTENSION_ENCRYPTED : EXPORT_FILE_EXTENSION;
    return pathlib.join(pathlib.dirname(data.filePath), `${exportId}${extension}`);
}

/**
 * Opens the output chain of an export: gzip, optionally encrypt, then the file.
 *
 * The encryption key is derived (PBKDF2) BEFORE the file is opened and the chain is joined by
 * pipeline() in the same tick the file stream is created, so an open failure (export directory
 * removed or unwritable, EMFILE) always has a listener. The file used to be opened first and left
 * without one while the key was derived, which crashed the export worker thread, and BullMQ re-ran
 * the job into the same crash.
 *
 * @param {string} filePath - Output file
 * @param {string|null} secret - Encryption secret, null for an unencrypted export
 * @returns {Promise<Object>} `input` (write NDJSON here), `output` (the file stream), `error()`
 *   (the first stream error, if any) and `destroy()` (closes every stream, for an early exit)
 */
async function openExportOutput(filePath, secret) {
    let encryptStream = null;
    if (secret) {
        const { createEncryptStream } = require('./stream-encrypt');
        encryptStream = await createEncryptStream(secret);
    }

    const gzipStream = zlib.createGzip();
    const fileStream = fs.createWriteStream(filePath, { mode: 0o600 });
    const streams = [gzipStream, encryptStream, fileStream].filter(Boolean);

    let streamError = null;
    pipeline(...streams, err => {
        if (err && !streamError) {
            streamError = err;
        }
    });

    return {
        input: gzipStream,
        output: fileStream,
        error: () => streamError,
        destroy() {
            for (const stream of streams) {
                stream.destroy();
            }
        }
    };
}

/**
 * Opens the download chain of a completed export: the file, then decryption when it is encrypted.
 *
 * pipeline() rather than pipe(): hapi destroys the stream it was handed when the client goes
 * away, and pipe() never passed that upstream, so every aborted download kept the file descriptor
 * open. It also carries a read error down to the response, which pipe() did not, leaving the
 * download hanging until the socket timed out.
 *
 * @param {Object} fileInfo - From Export.getFile()
 * @param {Function} onError - Called with a read or decryption error; the client going away is not one
 * @returns {Promise<stream.Readable>} The stream to respond with
 */
async function openExportReadStream(fileInfo, onError) {
    const fileReadStream = fs.createReadStream(fileInfo.filePath);

    if (!fileInfo.isEncrypted) {
        fileReadStream.on('error', err => onError(err));
        return fileReadStream;
    }

    const secret = await getSecret();
    if (!secret) {
        fileReadStream.destroy();
        throw createError('Encryption secret not available for decryption', 'EncryptionSecretMissing', 503);
    }

    let decryptStream;
    try {
        const { createDecryptStream } = require('./stream-encrypt');
        decryptStream = await createDecryptStream(secret);
    } catch (err) {
        fileReadStream.destroy();
        throw err;
    }

    return pipeline(fileReadStream, decryptStream, err => {
        if (err && err.code !== 'ERR_STREAM_PREMATURE_CLOSE') {
            onError(err);
        }
    });
}

function generateExportId() {
    return EXPORT_ID_PREFIX + crypto.randomBytes(12).toString('hex');
}

const createError = statusError;

// Error classifiers used by the export worker to decide between retrying, skipping a single
// message, or failing the whole export job.

function isTransientError(err) {
    if (['ETIMEDOUT', 'ECONNRESET', 'ENOTFOUND', 'EAI_AGAIN', 'ECONNREFUSED', 'EPIPE', 'EHOSTUNREACH'].includes(err.code)) {
        return true;
    }
    // 429: a throttled Gmail or Graph request, or an IMAP server throttling every FETCH retry
    // (the IMAP worker reports ImapFlow's ETHROTTLE as 429)
    // An account that is not connected right now is refused with a Boom 503, which has its status in
    // err.output only
    const statusCode = err.statusCode || err.output?.statusCode;
    if (statusCode === 429 || (statusCode >= 500 && statusCode < 600)) {
        return true;
    }
    if (err.code === 'Timeout' || err.message?.includes('timeout')) {
        return true;
    }
    return false;
}

// Account.assertMessageFound reports a missing message as a Boom 404 that carries the
// machine-readable code and status only in err.output, while client/RPC errors set plain
// err.code/err.statusCode - check both shapes
// DownloadIncomplete is ImapFlow reporting that the message disappeared while it was being read
function isSkippableError(err) {
    let errCode = err.output?.payload?.code || err.code;
    let statusCode = err.statusCode || err.output?.statusCode;
    return (
        errCode === 'MessageNotFound' ||
        errCode === ImapFlowErrorCode.DownloadIncomplete ||
        statusCode === 404 ||
        err.message?.includes('Failed to generate message ID')
    );
}

// Account.listMessages reports unknown folders as FolderNotFound (Boom error with the code in
// the payload), the Gmail and Outlook backends throw NotFound directly. Outlook bulk delete can
// also throw TrashNotFound, but the export worker never deletes messages, so it is not matched.
function isFolderMissingError(err) {
    let errCode = err.output?.payload?.code || err.code;
    return ['FolderNotFound', 'NotFound'].includes(errCode);
}

// Export truncation limits (max messages while indexing, max total bytes while exporting).
//
// Extracted from workers/export.js because the worker applies the same rule in three places and
// none of them can be reached from a test in place (they sit inside the BullMQ job body, behind
// a live account and a real folder listing). The rules:
//
//   * an unset, zero, non-numeric or negative stored setting means "use the default" - a negative
//     limit used to survive `Number(value) || DEFAULT` and then truncate every export at zero
//     messages, because `totalIndexed >= -1` is true from the start
//   * the comparison is `>=`, so the limit itself is the last value that still fits
//   * a limit of 0 passed in explicitly means unlimited, never "export nothing"

function resolveExportLimit(value, defaultValue) {
    const limit = Number(value);
    return Number.isFinite(limit) && limit > 0 ? limit : defaultValue;
}

function isExportLimitReached(current, limit) {
    return !!limit && current >= limit;
}

// Per-message errors worth retrying during a batch export: rate limits, a dropped batch response
// (Outlook reports these as EMISSING_RESPONSE), and the same transient network/5xx/timeout errors
// isTransientError already covers. Used by the export worker's API-account batch fetch path so a
// single transient blip does not fail an entire multi-message export.
function isRetryableError(err) {
    if (err.statusCode === 429 || ['rateLimitExceeded', 'userRateLimitExceeded', 'EMISSING_RESPONSE'].includes(err.code)) {
        return true;
    }
    return isTransientError(err);
}

// `opts` exists so tests can drive this against a scoped key with explicit limits instead of
// re-implementing the EVAL. Production always calls it with no overrides.
//
// An explicit override wins even when it is 0; a stored setting goes through
// resolveExportLimit() like every other numeric limit, because a stored 0 or '' is not a usable
// concurrency limit (`0 >= 0` refuses every export with 429 forever, and a non-numeric value
// makes the EVAL raise "attempt to compare nil with number").
async function tryAddToActiveSet(account, exportId, opts) {
    const { activeKey = ACTIVE_EXPORTS_KEY } = opts || {};
    const maxConcurrent = opts?.maxConcurrent ?? resolveExportLimit(await settings.get('exportMaxConcurrent'), DEFAULT_EXPORT_MAX_CONCURRENT);
    const maxGlobalConcurrent =
        opts?.maxGlobalConcurrent ?? resolveExportLimit(await settings.get('exportMaxGlobalConcurrent'), DEFAULT_EXPORT_MAX_GLOBAL_CONCURRENT);

    const accountPrefix = `${account}:`;
    const activeEntry = buildActiveEntry(account, exportId);

    const added = await redis.eval(
        CONCURRENT_CHECK_AND_ADD_SCRIPT,
        1,
        activeKey,
        maxConcurrent,
        maxGlobalConcurrent,
        accountPrefix,
        activeEntry,
        EXPORT_ID_PREFIX
    );

    if (!added) {
        throw createError('Maximum concurrent exports reached', 'TooManyExports', 429);
    }

    return activeEntry;
}

async function scanKeys(pattern) {
    const keys = [];
    let cursor = '0';
    do {
        // the batch size the account-key scan of an account deletion uses, which this runs beside
        const [nextCursor, batch] = await redis.scan(cursor, 'MATCH', pattern, 'COUNT', REDIS_BATCH_DELETE_SIZE);
        cursor = nextCursor;
        keys.push(...batch);
    } while (cursor !== '0');
    return keys;
}

function getExportKey(account, exportId) {
    return `${REDIS_PREFIX}exp:${account}:${exportId}`;
}

function getExportQueueKey(account, exportId) {
    return `${REDIS_PREFIX}exq:${account}:${exportId}`;
}

// The directory exports are written to and served from. Deliberately NOT a setting: the value is a
// filesystem path this process writes files into, so a settings editor that could move it would be an
// arbitrary file write, and an operator picks a deployment path through the environment anyway. This
// used to consult an `exportPath` setting first, which no schema declares and so nothing could ever
// have written.
// The export ids of each account, so listing an account's exports and removing them with the account
// read one set instead of scanning the whole keyspace. A separate key family on purpose: a key under
// `exp:` could be matched by the record pattern the startup backfill scans for.
function getExportIndexKey(account) {
    return `${REDIS_PREFIX}expidx:${account}`;
}

// Set once the startup backfill has indexed the exports created before the index existed
const EXPORT_INDEX_BACKFILL_KEY = `${REDIS_PREFIX}migration:exportIndex`;

/**
 * The export records of one account, read through the account's export index. Ids whose record
 * expired meanwhile are dropped from the index on the way, which is what keeps an index without an
 * expiry of its own from growing.
 *
 * @param {string} account - Account id
 * @returns {Promise<Object[]>} The stored records
 */
async function accountExportRecords(account) {
    const indexKey = getExportIndexKey(account);
    const exportIds = await redis.smembers(indexKey);
    const records = [];
    const expired = [];
    for (const exportId of exportIds) {
        const data = await redis.hgetall(getExportKey(account, exportId));
        if (data && data.exportId) {
            records.push(data);
        } else {
            expired.push(exportId);
        }
    }
    if (expired.length) {
        await redis.srem(indexKey, ...expired);
    }
    return records;
}

/**
 * Indexes the exports created before the per-account index existed. Runs once at startup (the
 * completion key is written last, so an interrupted run is repeated, and every write is idempotent).
 * Without it an export made before the upgrade would be missing from the index, and so would survive
 * the deletion of its account.
 *
 * @returns {Promise<number>} How many export records were indexed
 */
async function backfillExportIndex() {
    if (await redis.exists(EXPORT_INDEX_BACKFILL_KEY)) {
        return 0;
    }
    let indexed = 0;
    for (const key of await scanKeys(`${escapeRedisGlob(REDIS_PREFIX)}exp:*:${EXPORT_ID_PREFIX}*`)) {
        const [account, exportId] = await redis.hmget(key, 'account', 'exportId');
        if (account && exportId && key === getExportKey(account, exportId)) {
            await redis.sadd(getExportIndexKey(account), exportId);
            indexed++;
        }
    }
    await redis.set(EXPORT_INDEX_BACKFILL_KEY, new Date().toISOString());
    return indexed;
}

async function getExportPath() {
    return readEnvValue('EENGINE_EXPORT_PATH') || os.tmpdir();
}

async function getExportMaxAge() {
    const settingsMaxAge = await settings.get('exportMaxAge');
    const envMaxAge = readEnvValue('EENGINE_EXPORT_MAX_AGE');

    if (settingsMaxAge && !isNaN(settingsMaxAge)) return Number(settingsMaxAge);
    if (envMaxAge && !isNaN(envMaxAge)) return Number(envMaxAge);
    return DEFAULT_EXPORT_MAX_AGE;
}

// Resolve the retention window into the Redis `expire` TTL (seconds) and an absolute `expiresAt`
// timestamp (ms), used wherever an export key's expiry is (re)set.
async function getExportExpiry() {
    const maxAge = await getExportMaxAge();
    return { ttl: Math.ceil(maxAge / 1000), expiresAt: Date.now() + maxAge };
}

function toTimestamp(date) {
    const ts = new Date(date).getTime();
    if (isNaN(ts)) {
        throw new Error('Invalid date value');
    }
    return ts;
}

function calculateScore(timestamp, folder, messageId, uid) {
    const baseTimestamp = timestamp instanceof Date ? timestamp.getTime() : Number(timestamp) || Date.now();
    const baseSeconds = Math.floor(baseTimestamp / 1000);

    const uniqueKey = `${folder || ''}:${messageId || ''}:${uid || ''}`;
    const hash = crypto.createHash('sha256').update(uniqueKey).digest();
    const tiebreaker = (((hash[0] << 24) | (hash[1] << 16) | (hash[2] << 8) | hash[3]) >>> 0) % 1000000;

    return baseSeconds * 1000000 + tiebreaker;
}

// BullMQ states of a job that is still going to run, or is running (markInterruptedAsFailed())
const LIVE_JOB_STATES = new Set(['waiting', 'delayed', 'prioritized', 'waiting-children', 'active']);

// Recovery runs in every export worker as it starts, so an export whose job is still live belongs
// to BullMQ rather than to recovery: a waiting job is picked up by a worker, an active one is
// either running in a sibling worker or held by the lock of a worker that died, which lapses after
// the export worker's lockDuration so BullMQ's stalled check runs it again. Export.startProcessing()
// rebuilds an export from the start on every run, so a crash ends the same way however long the
// restart took. Only an export whose job is gone or finished is failed here.
//
// The removal is still the last word before anything is deleted, because a job read as finished or
// gone a moment ago is the only thing standing between recovery and a live export: BullMQ refuses,
// in the same script that would remove it, a job whose lock is held, so a removal that succeeded
// means no worker can run the job any more. A refused removal, or any other failure, keeps the
// export rather than deleting it on a guess.
async function removeAbandonedJob(job, account, exportId) {
    try {
        await job.remove();
    } catch (err) {
        logger.info({ msg: 'Kept an interrupted export, its job could not be removed', account, exportId, err });
        return false;
    }
    logger.info({ msg: 'Removed interrupted export job from queue', account, exportId });
    return true;
}

// Whether startup recovery should leave an export to the queue. A cancelled export is never left:
// running its job would reset the status to processing and undo the cancellation, so its job is
// removed (unless a worker holds it, and that worker sees the cancellation itself)
async function isLeftToQueue(job, status) {
    if (!job || status === 'cancelled') {
        return false;
    }
    return LIVE_JOB_STATES.has(await job.getState().catch(() => null));
}

// Sets the status in one step, unless the export was cancelled or its record is gone
const MOVE_STATUS_SCRIPT = `
local status = redis.call('HGET', KEYS[1], 'status')
if not status or status == 'cancelled' then
    return 0
end
redis.call('HSET', KEYS[1], 'status', ARGV[1])
return 1
`;

async function moveStatus(exportKey, status) {
    return (await redis.eval(MOVE_STATUS_SCRIPT, 1, exportKey, status)) === 1;
}

class Export {
    static async create(account, options) {
        const accountData = await redis.hgetall(accountDataKey(account));
        if (!accountData || !accountData.account) {
            throw createError('Account not found', 'AccountNotFound', 404);
        }

        const exportId = generateExportId();
        const exportKey = getExportKey(account, exportId);

        const maxAge = await getExportMaxAge();
        const exportPath = await getExportPath();
        const now = Date.now();
        const expiresAt = now + maxAge;

        const startDate = toTimestamp(options.startDate);
        const endDate = toTimestamp(options.endDate);

        const activeEntry = await tryAddToActiveSet(account, exportId);

        // Anything that fails after taking the slot has to give it back, or the account reads as
        // busy (429) until the sweeper notices
        try {
            await fs.promises.mkdir(exportPath, { recursive: true });

            const secret = await getSecret();
            const isEncrypted = !!secret;
            const fileExtension = isEncrypted ? EXPORT_FILE_EXTENSION_ENCRYPTED : EXPORT_FILE_EXTENSION;
            const filePath = pathlib.join(exportPath, `${exportId}${fileExtension}`);

            const exportData = {
                exportId,
                account,
                status: 'queued',
                phase: 'pending',
                folders: JSON.stringify(options.folders || []),
                startDate,
                endDate,
                textType: options.textType || '*',
                // Preserve an explicit 0 ("unlimited" per the API contract); only fall back when unset.
                maxBytes: Number.isInteger(options.maxBytes) ? options.maxBytes : 5 * 1024 * 1024,
                includeAttachments: options.includeAttachments ? '1' : '0',
                isEncrypted: isEncrypted ? '1' : '0',
                foldersScanned: 0,
                foldersTotal: 0,
                messagesQueued: 0,
                messagesExported: 0,
                messagesSkipped: 0,
                bytesWritten: 0,
                filePath,
                created: now,
                expiresAt,
                error: ''
            };

            const ttl = Math.ceil(maxAge / 1000);

            // The index has no expiry of its own: an export's retention is restarted when it starts and
            // completes, so an index expiring with the export it was created for dropped an export
            // that outlived it, and account deletion then left that export behind. Ids of expired
            // records are pruned whenever the index is read, including here.
            const indexKey = getExportIndexKey(account);
            await accountExportRecords(account);
            await redis.multi().hmset(exportKey, exportData).expire(exportKey, ttl).sadd(indexKey, exportId).exec();

            await exportQueue.add('export', { account, exportId }, { jobId: exportId, removeOnComplete: true, removeOnFail: true });
        } catch (err) {
            try {
                await redis.multi().srem(ACTIVE_EXPORTS_KEY, activeEntry).del(exportKey).exec();
            } catch (cleanupErr) {
                // the sweeper releases the slot eventually; the caller needs the original error
                logger.error({ msg: 'Failed to release the export slot', account, exportId, err: cleanupErr });
            }
            throw err;
        }

        logger.info({
            msg: 'Export job created',
            account,
            exportId,
            folders: options.folders,
            startDate: new Date(startDate).toISOString(),
            endDate: new Date(endDate).toISOString()
        });

        return {
            exportId,
            status: 'queued',
            created: new Date(now).toISOString()
        };
    }

    static async isCancelled(account, exportId) {
        const status = await redis.hget(getExportKey(account, exportId), 'status');
        return status === 'cancelled' || !status;
    }

    static async get(account, exportId) {
        const data = await redis.hgetall(getExportKey(account, exportId));
        return data && data.exportId ? Export.formatStatus(data) : null;
    }

    static formatStatus(data) {
        const toIsoDate = value => (value ? new Date(Number(value)).toISOString() : undefined);

        const result = {
            exportId: data.exportId,
            status: data.status,
            phase: data.phase !== 'pending' ? data.phase : undefined,
            folders: data.folders ? JSON.parse(data.folders) : [],
            startDate: toIsoDate(data.startDate),
            endDate: toIsoDate(data.endDate),
            isEncrypted: data.isEncrypted === '1',
            progress: {
                foldersScanned: Number(data.foldersScanned) || 0,
                foldersTotal: Number(data.foldersTotal) || 0,
                messagesQueued: Number(data.messagesQueued) || 0,
                messagesExported: Number(data.messagesExported) || 0,
                messagesSkipped: Number(data.messagesSkipped) || 0,
                bytesWritten: Number(data.bytesWritten) || 0
            },
            created: toIsoDate(data.created),
            expiresAt: toIsoDate(data.expiresAt),
            truncated: data.truncated === '1' || undefined,
            error: data.error || null
        };

        return result;
    }

    static async list(account, options = {}) {
        const page = Number(options.page) || 0;
        const pageSize = Number(options.pageSize) || 20;

        const exports = (await accountExportRecords(account)).map(data => ({
            exportId: data.exportId,
            status: data.status,
            created: data.created ? new Date(Number(data.created)).toISOString() : undefined,
            expiresAt: data.expiresAt ? new Date(Number(data.expiresAt)).toISOString() : undefined
        }));

        exports.sort((a, b) => new Date(b.created) - new Date(a.created));

        const total = exports.length;
        const pages = Math.ceil(total / pageSize) || 1;

        return {
            total,
            page,
            pages,
            exports: exports.slice(page * pageSize, (page + 1) * pageSize)
        };
    }

    static async delete(account, exportId) {
        const exportKey = getExportKey(account, exportId);
        const queueKey = getExportQueueKey(account, exportId);

        const data = await redis.hgetall(exportKey);
        if (!data || !data.exportId) {
            return false;
        }

        const isActive = data.status === 'processing';

        // Signal cancellation for active exports
        if (isActive) {
            await redis.hset(exportKey, 'status', 'cancelled');
        }

        const job = await exportQueue.getJob(exportId).catch(() => null);
        if (job) {
            await job.remove().catch(() => {});
        }

        // Active exports: worker will clean up when it detects cancellation
        // Non-active exports: clean up immediately
        if (!isActive) {
            await redis
                .multi()
                .del(exportKey)
                .del(queueKey)
                .srem(ACTIVE_EXPORTS_KEY, buildActiveEntry(account, exportId))
                .srem(getExportIndexKey(account), exportId)
                .exec();

            await Export.removeFile(exportId, data);
        }

        logger.info({ msg: 'Export deleted', account, exportId });
        return true;
    }

    /**
     * Removes every export of an account, the way deleting each one through the API would: a queued
     * export is dropped with its job, a running one is cancelled (its worker removes the file), and a
     * finished one goes with its file. Called when the account is deleted. The records used to stay
     * for their whole retention window, still downloadable by an instance-wide credential, and a
     * new account registered under the same id inherited them.
     *
     * @param {string} account - Account id
     * @returns {Promise<number>} How many exports were removed
     */
    static async deleteForAccount(account) {
        let removed = 0;
        for (const { exportId } of await accountExportRecords(account)) {
            if (await Export.delete(account, exportId)) {
                removed++;
            }
        }
        // A running export is only marked cancelled and keeps its id in the index until its worker,
        // or complete(), fail() or the restart sweep, removes it (see discardIfCancelled())
        return removed;
    }

    /**
     * Unlinks the export's own file, if its record names one. The path is derived from the id,
     * never taken as stored (see exportFilePath()); a file that is already gone is not an error.
     *
     * @param {string} exportId - Export id
     * @param {Object} data - The export record as stored
     */
    static async removeFile(exportId, data) {
        const filePath = exportFilePath(exportId, data);
        if (filePath) {
            await fs.promises.unlink(filePath).catch(() => {});
        }
    }

    static async update(account, exportId, updates) {
        if (Object.keys(updates).length > 0) {
            await redis.hmset(getExportKey(account, exportId), updates);
        }
    }

    static async startProcessing(account, exportId) {
        const exportKey = getExportKey(account, exportId);
        const queueKey = getExportQueueKey(account, exportId);

        // A job can run again after its export was cancelled, see markInterruptedAsFailed()
        if (!(await moveStatus(exportKey, 'processing'))) {
            throw createError('Export cancelled by user', 'ExportCancelled');
        }

        const { ttl, expiresAt } = await getExportExpiry();

        // Reset progress and clear any previously indexed queue so that each (re)run -- including a
        // BullMQ stalled-job reprocess -- rebuilds the queue and rewrites the (truncated) output file
        // from scratch, keeping counters and file content consistent.
        await redis
            .multi()
            .hmset(exportKey, {
                phase: 'indexing',
                expiresAt,
                foldersScanned: 0,
                foldersTotal: 0,
                messagesQueued: 0,
                messagesExported: 0,
                messagesSkipped: 0,
                bytesWritten: 0,
                truncated: '0'
            })
            .del(queueKey)
            .expire(exportKey, ttl)
            .exec();
    }

    static async extendExpiry(account, exportId) {
        const exportKey = getExportKey(account, exportId);
        const queueKey = getExportQueueKey(account, exportId);
        const { ttl, expiresAt } = await getExportExpiry();

        // Keep both the export hash and the pending-message queue alive for the full retention window
        // while a long export is still running, and surface the refreshed expiry to status readers.
        await redis.multi().hset(exportKey, 'expiresAt', expiresAt).expire(exportKey, ttl).expire(queueKey, ttl).exec();
    }

    static async queueMessage(account, exportId, messageInfo) {
        return (await Export.queueMessages(account, exportId, [messageInfo])) === 1;
    }

    /**
     * Queues messages of an export: per message the ZADD, the count of a new member and the queue's
     * expiry (copied from the record's), all of them sent as one pipeline. Indexing used to send one
     * call per message. A retried folder queues the messages its failed attempt already queued, and
     * only a new member counts, see the script
     * @param {string} account
     * @param {string} exportId
     * @param {Object[]} messages - { folder, messageId, uid, size, date }
     * @returns {Promise<number>} How many were new
     */
    static async queueMessages(account, exportId, messages) {
        if (!messages.length) {
            return 0;
        }

        const queueKey = getExportQueueKey(account, exportId);
        const exportKey = getExportKey(account, exportId);

        const pipeline = redis.pipeline();
        for (const messageInfo of messages) {
            const score = calculateScore(messageInfo.date, messageInfo.folder, messageInfo.messageId, messageInfo.uid);
            const value = msgpack
                .encode({
                    folder: messageInfo.folder,
                    messageId: messageInfo.messageId,
                    uid: messageInfo.uid,
                    size: messageInfo.size || 0
                })
                .toString('base64url');
            pipeline.eeExportQueueAdd(exportKey, queueKey, score, value, 'messagesQueued');
        }

        let added = 0;
        for (const [err, result] of await pipeline.exec()) {
            if (err) {
                throw err;
            }
            if (result) {
                added++;
            }
        }
        return added;
    }

    static async getNextBatch(account, exportId, limit) {
        const queueKey = getExportQueueKey(account, exportId);
        // Atomically pop the lowest-scored (oldest) messages so each is processed exactly once.
        // This avoids cursor-based reprocessing and the boundary drops that an exclusive score bound
        // caused when two messages shared the same score.
        const results = await redis.zpopmin(queueKey, limit);

        // ZPOPMIN returns [member, score, member, score, ...]; only the decoded member is needed.
        const messages = [];
        for (let i = 0; i < results.length; i += 2) {
            try {
                messages.push(msgpack.decode(Buffer.from(results[i], 'base64url')));
            } catch (err) {
                logger.error({ msg: 'Failed to decode message info', account, exportId, err });
                // ZPOPMIN already removed the entry, so it will never be exported;
                // count it as skipped to keep messagesQueued === exported + skipped
                await Export.incrementSkipped(account, exportId);
            }
        }

        return messages;
    }

    static async incrementExported(account, exportId, bytesWritten = 0) {
        const exportKey = getExportKey(account, exportId);
        await redis.multi().hincrby(exportKey, 'messagesExported', 1).hincrby(exportKey, 'bytesWritten', bytesWritten).exec();
    }

    static async incrementSkipped(account, exportId) {
        await redis.hincrby(getExportKey(account, exportId), 'messagesSkipped', 1);
    }

    /**
     * Adds a batch worth of progress to the export record in one round trip
     * @param {string} account
     * @param {string} exportId
     * @param {{exported?: number, bytesWritten?: number, skipped?: number}} counts
     */
    static async incrementCounters(account, exportId, counts) {
        const exportKey = getExportKey(account, exportId);
        const fields = [
            ['messagesExported', counts.exported],
            ['bytesWritten', counts.bytesWritten],
            ['messagesSkipped', counts.skipped]
        ].filter(([, value]) => value);
        if (!fields.length) {
            return;
        }
        const multi = redis.multi();
        for (const [field, value] of fields) {
            multi.hincrby(exportKey, field, value);
        }
        await multi.exec();
    }

    static async complete(account, exportId) {
        const exportKey = getExportKey(account, exportId);
        const queueKey = getExportQueueKey(account, exportId);

        if (!(await moveStatus(exportKey, 'completed'))) {
            await Export.discardIfCancelled(account, exportId);
            return;
        }

        // Start the retention window at completion time so a long-running export stays downloadable for
        // the full retention period rather than the time left over from when processing started.
        const { ttl, expiresAt } = await getExportExpiry();

        await redis
            .multi()
            .hmset(exportKey, { phase: 'complete', expiresAt })
            .del(queueKey)
            .srem(ACTIVE_EXPORTS_KEY, buildActiveEntry(account, exportId))
            .expire(exportKey, ttl)
            .exec();

        logger.info({ msg: 'Export completed', account, exportId });
    }

    static async fail(account, exportId, error) {
        const exportKey = getExportKey(account, exportId);
        const queueKey = getExportQueueKey(account, exportId);

        const exportData = await redis.hgetall(exportKey);
        if (!exportData || !exportData.exportId) {
            // Key already deleted, just clean up active set
            await redis.srem(ACTIVE_EXPORTS_KEY, buildActiveEntry(account, exportId));
            return;
        }

        if (await Export.discardIfCancelled(account, exportId, exportData)) {
            return;
        }

        await redis
            .multi()
            .hmset(exportKey, {
                status: 'failed',
                error: error || 'Unknown error'
            })
            .del(queueKey)
            .srem(ACTIVE_EXPORTS_KEY, buildActiveEntry(account, exportId))
            .exec();

        logger.warn({ msg: 'Export failed', account, exportId, error });
    }

    static async deleteFully(account, exportId) {
        const exportKey = getExportKey(account, exportId);
        const queueKey = getExportQueueKey(account, exportId);

        await redis
            .multi()
            .del(exportKey)
            .del(queueKey)
            .srem(ACTIVE_EXPORTS_KEY, buildActiveEntry(account, exportId))
            .srem(getExportIndexKey(account), exportId)
            .exec();
    }

    /**
     * Removes an export, record and file, when it was cancelled while running. Deleting a running
     * export (directly, or with its account) only marks it cancelled and leaves the removal to its
     * worker, but a worker past its last cancellation check finished it through complete() or fail()
     * instead, and a restart turned it into a failed export: in each case the record and the file of
     * an export that was asked to go stayed for the whole retention window.
     *
     * @param {string} account
     * @param {string} exportId
     * @param {Object} [data] - The stored record, when the caller already read it
     * @returns {Promise<boolean>} true when the export was cancelled and is now gone
     */
    static async discardIfCancelled(account, exportId, data) {
        data = data || (await redis.hgetall(getExportKey(account, exportId)));
        if (!data || data.status !== 'cancelled') {
            return false;
        }
        await Export.deleteFully(account, exportId);
        await Export.removeFile(exportId, data);
        logger.info({ msg: 'Removed an export cancelled while it ran', account, exportId });
        return true;
    }

    static async markInterruptedAsFailed() {
        const activeExports = await redis.smembers(ACTIVE_EXPORTS_KEY);

        for (const entry of activeExports) {
            try {
                const parsed = parseActiveEntry(entry);
                if (!parsed) continue;
                const { account, exportId } = parsed;

                const data = await redis.hgetall(getExportKey(account, exportId));

                if (!data || !data.exportId) {
                    // Stale entry -- export hash expired, clean up active set
                    await redis.srem(ACTIVE_EXPORTS_KEY, entry);
                    continue;
                }

                if (data && (data.status === 'processing' || data.status === 'queued' || data.status === 'cancelled')) {
                    const job = await exportQueue.getJob(exportId).catch(() => null);
                    if (await isLeftToQueue(job, data.status)) {
                        continue;
                    }
                    if (job && !(await removeAbandonedJob(job, account, exportId))) {
                        continue;
                    }

                    await Export.fail(account, exportId, 'Export interrupted by application restart');

                    await Export.removeFile(exportId, data);
                }
            } catch (err) {
                logger.error({ msg: 'Failed to mark interrupted export as failed', entry, err });
            }
        }
    }

    /**
     * Removes export files no export record of this instance names. A file is only an orphan once
     * it is older than the retention window: another instance on the same host, with its own Redis,
     * writes to the same default directory, and its exports are unknown here while it still serves
     * them. Any export, of any instance, is past its download window by then
     * @returns {Promise<number>} how many files were removed
     */
    static async cleanup() {
        const exportPath = await getExportPath();
        // files modified after this may still be served by another instance sharing the directory
        const cutoff = Date.now() - (await getExportMaxAge());
        let cleaned = 0;

        try {
            const files = await fs.promises.readdir(exportPath);

            for (const file of files) {
                // the whole name: the default directory is the temporary directory all programs share
                if (!EXPORT_FILE_NAME.test(file)) continue;

                const stat = await fs.promises.stat(pathlib.join(exportPath, file)).catch(() => null);
                if (!stat || stat.mtimeMs > cutoff) continue;

                const exportId = file.split('.')[0];
                const pattern = `${escapeRedisGlob(REDIS_PREFIX)}exp:*:${escapeRedisGlob(exportId)}`;
                const keys = await scanKeys(pattern);

                if (keys.length === 0) {
                    try {
                        await fs.promises.unlink(pathlib.join(exportPath, file));
                        cleaned++;
                        logger.info({ msg: 'Cleaned up orphaned export file', file });
                    } catch (err) {
                        logger.error({ msg: 'Failed to clean up export file', file, err });
                    }
                }
            }
        } catch (err) {
            logger.error({ msg: 'Failed to list export directory', exportPath, err });
        }

        return cleaned;
    }

    static async getFile(account, exportId) {
        const data = await redis.hgetall(getExportKey(account, exportId));

        if (!data || !data.exportId) {
            return null;
        }

        if (data.status !== 'completed') {
            throw createError('Export not completed', 'ExportNotReady', 400);
        }

        // The export's own file, whatever the record says (see exportFilePath())
        const filePath = exportFilePath(exportId, data);
        if (!filePath) {
            throw createError('Export file not found', 'FileNotFound', 404);
        }

        try {
            await fs.promises.access(filePath, fs.constants.R_OK);
        } catch {
            throw createError('Export file not found', 'FileNotFound', 404);
        }

        const isEncrypted = data.isEncrypted === '1';

        return {
            filePath,
            filename: `${exportId}.ndjson.gz`,
            isEncrypted
        };
    }
}

module.exports = {
    Export,
    generateExportId,
    exportFilePath,
    openExportOutput,
    openExportReadStream,
    calculateScore,
    getExportKey,
    getExportQueueKey,
    getExportIndexKey,
    backfillExportIndex,
    getExportPath,
    getExportMaxAge,
    isTransientError,
    isSkippableError,
    isFolderMissingError,
    isRetryableError,
    resolveExportLimit,
    isExportLimitReached,
    DEFAULT_EXPORT_MAX_MESSAGE_SIZE,
    // Exported so test/export-concurrency-test.js drives the real limiter (and the real entry
    // encoding) rather than re-implementing the EVAL, which a copy could never keep in step with.
    tryAddToActiveSet,
    buildActiveEntry,
    parseActiveEntry,
    ACTIVE_EXPORTS_KEY
};
