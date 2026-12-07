'use strict';

// EENGINE_EXTRA_CA_CERTS (lib/extra-ca.js): a PEM bundle whose certificates every TLS client of the thread trusts
// on top of the system CAs. applyExtraCa() changes the process-wide defaults of the thread it runs in, so it runs in
// a worker thread here, which is also how every EmailEngine worker gets it.

const test = require('node:test');
const assert = require('node:assert').strict;
const tls = require('node:tls');
const { Worker } = require('node:worker_threads');

const { parseCaBundle, applyExtraCa } = require('../lib/extra-ca');
const { createSelfSignedCertificate } = require('../lib/tls/self-signed');

const WORKER = `
const { parentPort, workerData } = require('node:worker_threads');
const tls = require('node:tls');
const { applyExtraCa } = require(workerData.module);
const before = tls.getCACertificates('default').length;
const added = applyExtraCa(name => (name === 'EENGINE_EXTRA_CA_CERTS' ? workerData.pem : undefined));
const socket = tls.connect({ host: '127.0.0.1', port: workerData.port, servername: 'fixture.test' }, () => {
    parentPort.postMessage({ before, after: tls.getCACertificates('default').length, added, authorized: socket.authorized });
    socket.end();
});
socket.on('error', err => parentPort.postMessage({ before, added, error: err.code || err.message }));
`;

const runInWorker = (pem, port) =>
    new Promise((resolve, reject) => {
        const worker = new Worker(WORKER, { eval: true, workerData: { pem, port, module: require.resolve('../lib/extra-ca') } });
        worker.once('message', message => {
            resolve(message);
            worker.terminate();
        });
        worker.once('error', reject);
    });

test('a self-signed server certificate in the bundle is trusted by the thread that applies it', async t => {
    const { cert, privateKey } = await createSelfSignedCertificate({ hostnames: ['fixture.test'], keyType: 'ec' });
    // the client closes the connection; the worker is terminated right after it answers, which can reset the
    // connection under the server's socket (seen on Node 22 in CI), so a reset here is not an error of the test
    const server = tls.createServer({ cert, key: privateKey }, socket => socket.on('error', () => {}));
    server.on('tlsClientError', () => {});
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    t.after(() => server.close());
    const { port } = server.address();

    const trusted = await runInWorker(cert, port);
    assert.equal(trusted.added, 1);
    assert.equal(trusted.after, trusted.before + 1);
    assert.equal(trusted.authorized, true);

    // without the bundle the same server is refused
    const untrusted = await runInWorker('', port);
    assert.equal(untrusted.added, 0);
    assert.match(String(untrusted.error), /SELF_SIGNED|UNABLE_TO_VERIFY|DEPTH_ZERO/);
});

test('a bundle is split into its certificates, each checked', async () => {
    const one = (await createSelfSignedCertificate({ hostnames: ['a.test'], keyType: 'ec' })).cert;
    const two = (await createSelfSignedCertificate({ hostnames: ['b.test'], keyType: 'ec' })).cert;
    assert.equal(parseCaBundle(`# comment\n${one}\n${two}`).length, 2);
    assert.throws(() => parseCaBundle('not a certificate'), /EENGINE_EXTRA_CA_CERTS holds no PEM certificate/);
    assert.throws(() => parseCaBundle('-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----'), /certificate 1 does not parse/);
    assert.throws(() => parseCaBundle(`${one}\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----`), /something other than CERTIFICATE blocks/);
});

test('without the variable nothing changes', () => {
    const before = tls.getCACertificates('default').length;
    assert.equal(
        applyExtraCa(() => undefined),
        0
    );
    assert.equal(tls.getCACertificates('default').length, before);
});
