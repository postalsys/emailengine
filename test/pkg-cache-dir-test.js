'use strict';

// The packaged binary unpacks files into ~/.cache/pkg. From v2.87.0 to v2.99.1 it exited at startup
// when the user it ran as had no usable home directory, which was every server set up by install.sh.

const test = require('node:test');
const assert = require('node:assert').strict;
const fs = require('node:fs');
const os = require('node:os');
const pathlib = require('node:path');

const { ensurePkgCacheDir } = require('../lib/pkg-cache-dir');

function setup(t) {
    const dir = fs.mkdtempSync(pathlib.join(os.tmpdir(), 'ee-pkg-cache-'));
    const listeners = new Set(process.listeners('exit'));
    t.after(() => {
        for (const listener of process.listeners('exit').filter(entry => !listeners.has(entry))) {
            process.removeListener('exit', listener);
        }
        fs.rmSync(dir, { recursive: true, force: true });
    });
    const env = {};
    const run = (homedir, extra) => ensurePkgCacheDir({ packaged: true, env, homedir, tmpdir: () => dir, ...extra });
    return { dir, env, run, added: () => process.listeners('exit').filter(entry => !listeners.has(entry)) };
}

test('ensurePkgCacheDir', async t => {
    await t.test('keeps a home directory that works, and leaves nothing in it', st => {
        const { dir, env, run } = setup(st);
        const home = pathlib.join(dir, 'home');
        assert.equal(
            run(() => home),
            null
        );
        assert.deepEqual(env, {});
        assert.deepEqual(fs.readdirSync(pathlib.join(home, '.cache', 'pkg')), []);
    });

    await t.test('falls back when the home directory is a file', st => {
        const { dir, env, run, added } = setup(st);
        const home = pathlib.join(dir, 'binary');
        fs.writeFileSync(home, '');
        const fallback = run(() => home);
        assert.equal(pathlib.dirname(fallback), dir);
        assert.equal(env.PKG_NATIVE_CACHE_PATH, fallback);
        assert.ok(fs.statSync(fallback).isDirectory());

        fs.writeFileSync(pathlib.join(fallback, 'unpacked'), '');
        assert.equal(added().length, 1);
        added()[0]();
        assert.equal(fs.existsSync(fallback), false, 'removed on exit');
    });

    await t.test('falls back when the user has no home directory', st => {
        const { env, run } = setup(st);
        const fallback = run(() => {
            throw new Error('ENOENT: no such file or directory, uv_os_homedir');
        });
        assert.ok(fallback);
        assert.equal(env.PKG_NATIVE_CACHE_PATH, fallback);
    });

    await t.test('leaves a directory chosen by the operator alone', st => {
        const { env, run } = setup(st);
        env.PKG_NATIVE_CACHE_PATH = '/srv/cache';
        assert.equal(
            run(() => '/nonexistent'),
            null
        );
        assert.equal(env.PKG_NATIVE_CACHE_PATH, '/srv/cache');
    });

    await t.test('does nothing outside a packaged binary', st => {
        const { env, run } = setup(st);
        const homedir = () => assert.fail('must not look at the home directory');
        assert.equal(run(homedir, { packaged: false }), null);
        assert.deepEqual(env, {});
    });

    await t.test('leaves the error to pkg when there is no temporary directory either', st => {
        const { dir, env, run } = setup(st);
        const missing = () => pathlib.join(dir, 'missing', 'deeper');
        fs.writeFileSync(pathlib.join(dir, 'missing'), '');
        assert.equal(run(missing, { tmpdir: missing }), null);
        assert.deepEqual(env, {});
    });

    await t.test('the command line entry calls it before it loads anything else', () => {
        const entry = fs.readFileSync(pathlib.join(__dirname, '..', 'bin', 'emailengine.js'), 'utf8');
        const first = entry.match(/require\('(\.\.?\/[^']+)'\)/);
        assert.equal(first[1], '../lib/pkg-cache-dir');
    });
});
