'use strict';

// Hardening of the IMAP proxy's pre-authentication surface (lib/imapproxy/imap-core) and of the
// handoff to the upstream session (lib/imapproxy/proxy-handoff.js).
//
//  - A deeply nested list is a parse error, and the debug-log compile of a parsed command can not
//    throw out of the socket's data handler (it used to overflow the stack and kill the worker).
//  - Literals are refused before any data is accepted when the command can not run in the current
//    state, and a single command can not announce literals without bound.
//  - maxConnections refuses excess connections with a BYE.
//  - A reset while waiting for the PROXY header does not crash, and a silent socket times out.
//  - At handoff, bytes the client sent after LOGIN reach the upstream, a client that left during
//    LOGIN gets its upstream closed, and the proxy logs carry the account id.

const test = require('node:test');
const assert = require('node:assert').strict;
const net = require('node:net');
const { PassThrough } = require('node:stream');

const { IMAPServer, imapHandler } = require('../lib/imapproxy/imap-core/index.js');
const { IMAPCommand } = require('../lib/imapproxy/imap-core/lib/imap-command');
const { MAX_NESTING_DEPTH } = require('../lib/imapproxy/imap-core/lib/handler/imap-parser');
const { createProxyAuthHandler } = require('../lib/imapproxy/proxy-handoff');
const waitUntil = require('./helpers/wait-until');

function startServer(options, onAuth) {
    return new Promise((resolve, reject) => {
        const server = new IMAPServer(
            Object.assign(
                {
                    secure: false,
                    disableSTARTTLS: true,
                    proxyMode: true,
                    logger: false,
                    id: { name: 'EmailEngine IMAP Proxy Test' }
                },
                options
            )
        );
        if (onAuth) {
            server.onAuth = onAuth;
        }
        server.on('error', reject);
        server.listen(0, '127.0.0.1', () => resolve({ server, port: server.server.address().port }));
    });
}

function closeServer(server) {
    return new Promise(resolve => server.close(() => resolve()));
}

// Connects and collects everything the server sends. `send(text)` writes raw data, `waitFor(re)`
// resolves once the collected text matches.
function connectClient(port, { proxyHeader } = {}) {
    const socket = net.connect({ port, host: '127.0.0.1' });
    socket.setEncoding('utf8');
    const client = { socket, buffer: '', closed: false };
    let waiters = [];
    const check = () => {
        waiters = waiters.filter(w => {
            if (w.re.test(client.buffer)) {
                clearTimeout(w.timer);
                w.resolve(client.buffer);
                return false;
            }
            if (client.closed) {
                clearTimeout(w.timer);
                w.reject(new Error(`connection closed before ${w.re}; got: ${client.buffer.slice(-500)}`));
                return false;
            }
            return true;
        });
    };
    socket.on('data', chunk => {
        client.buffer += chunk;
        check();
    });
    socket.on('error', () => false);
    socket.on('close', () => {
        client.closed = true;
        check();
    });
    if (proxyHeader) {
        socket.write(proxyHeader);
    }
    client.send = text => socket.write(text);
    client.waitFor = (re, timeout = 4000) =>
        new Promise((resolve, reject) => {
            const w = { re, resolve, reject };
            w.timer = setTimeout(() => {
                waiters = waiters.filter(x => x !== w);
                reject(new Error(`timed out waiting for ${re}; got: ${client.buffer.slice(-500)}`));
            }, timeout);
            waiters.push(w);
            check();
        });
    client.waitClosed = (timeout = 4000) =>
        new Promise((resolve, reject) => {
            if (client.closed) {
                return resolve();
            }
            const timer = setTimeout(() => reject(new Error('connection was not closed')), timeout);
            socket.once('close', () => {
                clearTimeout(timer);
                resolve();
            });
        });
    return client;
}

function nested(depth) {
    return '('.repeat(depth) + 'a' + ')'.repeat(depth);
}

test('parser refuses a list nested deeper than MAX_NESTING_DEPTH', () => {
    assert.throws(() => imapHandler.parser(`A1 ID ${nested(6000)}`), /Too deep nesting/);
    assert.throws(() => imapHandler.parser(`A1 ID ${nested(MAX_NESTING_DEPTH + 1)}`), /Too deep nesting/);

    // ordinary nesting is unaffected
    const parsed = imapHandler.parser('A1 UID FETCH 1:* (FLAGS BODY.PEEK[HEADER.FIELDS (FROM TO)]<0.100>)');
    assert.equal(parsed.command, 'UID FETCH');
    assert.ok(imapHandler.parser(`A1 ID ${nested(50)}`).attributes);
});

test('the debug-log compile of a parsed command never throws', () => {
    // A tree deeper than the compiler's stack can handle, built by hand to bypass the parser cap.
    let root = [];
    let cur = root;
    for (let i = 0; i < 200000; i++) {
        let next = [];
        cur.push(next);
        cur = next;
    }
    const command = new IMAPCommand({ _badCount: 0 });
    command.tag = 'A1';
    command.command = 'ID';
    command.parsed = { tag: 'A1', command: 'ID', attributes: root };
    assert.equal(command.compileForLog(), 'A1 ID (* payload not loggable *)');
});

test('a deeply nested command over the socket gets BAD and the connection keeps working', async () => {
    const { server, port } = await startServer();
    try {
        const client = connectClient(port);
        await client.waitFor(/\* OK /);
        client.send(`A1 ID ${nested(6000)}\r\n`);
        await client.waitFor(/^A1 BAD .*Too deep nesting/m);
        client.send('A2 NOOP\r\n');
        await client.waitFor(/^A2 OK/m);
        client.socket.destroy();
    } finally {
        await closeServer(server);
    }
});

test('literals are refused before login when the command can not run yet', async () => {
    const { server, port } = await startServer();
    try {
        const client = connectClient(port);
        await client.waitFor(/\* OK /);
        client.send('A1 APPEND INBOX {1048576}\r\n');
        await client.waitFor(/^A1 BAD APPEND not allowed now/m);
        assert.doesNotMatch(client.buffer, /\+ Go ahead/);

        // the refused command is dropped entirely, the next line is a new command
        client.send('A2 NOOP\r\n');
        await client.waitFor(/^A2 OK/m);
        client.socket.destroy();
    } finally {
        await closeServer(server);
    }
});

test('a single command can not announce literals without bound', async () => {
    const { server, port } = await startServer();
    try {
        const client = connectClient(port);
        await client.waitFor(/\* OK /);
        let payload = 'A1 ID (';
        for (let i = 0; i < 40; i++) {
            payload += '{1}\r\na ';
        }
        client.send(payload + ')\r\n');
        await client.waitFor(/^A1 NO Too much literal data/m);
        // Count the continuations that preceded the refusal. The lines left in the payload after
        // it are parsed as new commands, and how many of their answers have already arrived
        // depends on socket chunking (the CI runners deliver them together with the NO)
        const beforeRefusal = client.buffer.split('A1 NO Too much literal data')[0];
        assert.equal(beforeRefusal.split('+ Go ahead').length - 1, 32);
        client.socket.destroy();
    } finally {
        await closeServer(server);
    }
});

test('maxConnections refuses excess connections with a BYE', async () => {
    const { server, port } = await startServer({ maxConnections: 2 });
    try {
        const first = connectClient(port);
        const second = connectClient(port);
        await first.waitFor(/\* OK /);
        await second.waitFor(/\* OK /);

        const third = connectClient(port);
        await third.waitFor(/\* BYE Too many connections/);
        await third.waitClosed();

        // a slot frees up once a connection closes
        first.socket.destroy();
        const deadline = Date.now() + 4000;
        while (server._socketCount > 1 && Date.now() < deadline) {
            await new Promise(r => setTimeout(r, 20));
        }
        const fourth = connectClient(port);
        await fourth.waitFor(/\* OK /);

        second.socket.destroy();
        fourth.socket.destroy();
    } finally {
        await closeServer(server);
    }
});

test('PROXY protocol: a reset before the header does not crash, a silent socket times out', async () => {
    const { server, port } = await startServer({ useProxy: ['*'], proxyHeaderTimeout: 200 });
    try {
        // reset while the server waits for the header
        const reset = net.connect({ port, host: '127.0.0.1' });
        reset.on('error', () => false);
        await new Promise(resolve => reset.once('connect', resolve));
        reset.write('PROX');
        await new Promise(r => setTimeout(r, 50));
        reset.resetAndDestroy();
        await new Promise(r => setTimeout(r, 100));

        // a socket that never sends the header is closed by the server
        const silent = connectClient(port);
        await silent.waitClosed(2000);

        // and a proper header still works
        const client = connectClient(port, { proxyHeader: 'PROXY TCP4 10.0.0.1 10.0.0.2 1234 993\r\n' });
        await client.waitFor(/\* OK .*10\.0\.0\.1/);
        client.socket.destroy();
    } finally {
        await closeServer(server);
    }
});

// Handoff through the real LOGIN path, with a stub upstream (PassThrough pair) and stub auth.

function fakeLogger(records, bindings = {}) {
    const log = {};
    for (const level of ['trace', 'debug', 'info', 'warn', 'error', 'fatal']) {
        log[level] = entry => records.push(Object.assign({ level }, bindings, entry));
    }
    log.child = extra => fakeLogger(records, Object.assign({}, bindings, extra));
    return log;
}

function makeHandoff({ authDelay = 0, recheck, recheckInterval } = {}) {
    const records = [];
    const state = { records, closed: 0, upstreamLogBindings: null };
    const readSocket = new PassThrough();
    const writeSocket = new PassThrough();
    state.upstreamReceived = '';
    writeSocket.on('data', chunk => {
        state.upstreamReceived += chunk.toString();
    });
    const imapClient = {
        close() {
            state.closed++;
        }
    };
    const handler = createProxyAuthHandler({
        onAuth: async () => {
            if (authDelay) {
                await new Promise(r => setTimeout(r, authDelay));
            }
            return { accountData: { account: 'acct-123' }, imapConfig: { host: 'upstream' } };
        },
        createProxy: async ({ logger }) => {
            logger.info({ msg: 'upstream logger probe' });
            return { readSocket, writeSocket, imapClient };
        },
        logger: fakeLogger(records),
        serverLogger: fakeLogger(records),
        metrics: () => false,
        logRaw: false,
        recheck,
        recheckInterval
    });
    return { handler, state };
}

test('handoff: bytes pipelined after LOGIN reach the upstream, logs carry the account id', async () => {
    const { handler, state } = makeHandoff({ authDelay: 100 });
    const { server, port } = await startServer({}, handler);
    try {
        const client = connectClient(port);
        await client.waitFor(/\* OK /);
        // one in the same chunk as LOGIN, one written while LOGIN is still running
        client.send('A1 LOGIN user pass\r\nA2 NOOP\r\n');
        await new Promise(r => setTimeout(r, 30));
        client.send('A3 SELECT INBOX\r\n');
        await client.waitFor(/^A1 OK/m);

        const deadline = Date.now() + 4000;
        while (!state.upstreamReceived.includes('A3 SELECT INBOX') && Date.now() < deadline) {
            await new Promise(r => setTimeout(r, 20));
        }
        assert.equal(state.upstreamReceived, 'A2 NOOP\r\nA3 SELECT INBOX\r\n');

        // later traffic keeps flowing, in order
        client.send('A4 LOGOUT\r\n');
        while (!state.upstreamReceived.includes('A4') && Date.now() < deadline) {
            await new Promise(r => setTimeout(r, 20));
        }
        assert.match(state.upstreamReceived, /A3 SELECT INBOX\r\nA4 LOGOUT\r\n$/);

        const probe = state.records.find(r => r.msg === 'upstream logger probe');
        assert.equal(probe.account, 'acct-123');
        const enabled = state.records.find(r => r.msg === 'Proxy mode enabled');
        assert.equal(enabled.account, 'acct-123');

        client.socket.destroy();
    } finally {
        await closeServer(server);
    }
});

test('handoff: a client that disconnects during LOGIN gets its upstream closed', async () => {
    const { handler, state } = makeHandoff({ authDelay: 200 });
    const { server, port } = await startServer({}, handler);
    try {
        const client = connectClient(port);
        await client.waitFor(/\* OK /);
        client.send('A1 LOGIN user pass\r\n');
        await new Promise(r => setTimeout(r, 30));
        client.socket.destroy();

        const deadline = Date.now() + 4000;
        while (!state.closed && Date.now() < deadline) {
            await new Promise(r => setTimeout(r, 20));
        }
        assert.equal(state.closed, 1, 'upstream connection must be closed');
        assert.ok(state.records.some(r => /Client disconnected during login/.test(r.msg)));
    } finally {
        await closeServer(server);
    }
});

test('an internal fault during authentication is not reflected to the client', async () => {
    // AUTHENTICATE PLAIN used to hand an onAuth error straight back, which imap-core sent as
    // `BAD <message>`: an upstream or Redis error text reached a client that had not logged in,
    // and the BAD counted against the connection's bad-command budget. Both commands now answer
    // an error that names no IMAP response with a bare NO [TEMPFAIL], and one that does with
    // exactly that response.
    const faults = {
        fault: new Error('Connection to 10.0.0.5:6379 lost'),
        response: Object.assign(new Error('[UNAVAILABLE] Temporary failure, try again later'), { response: 'NO' })
    };
    const { server, port } = await startServer({}, (login, session, callback) => callback(faults[login.username] || null, null));
    try {
        const client = connectClient(port);
        await client.waitFor(/\* OK /);

        client.send(`A1 AUTHENTICATE PLAIN ${Buffer.from('\0fault\0pass').toString('base64')}\r\n`);
        await client.waitFor(/^A1 /m);
        assert.match(client.buffer, /^A1 NO \[TEMPFAIL\]/m);

        client.send('A2 LOGIN fault pass\r\n');
        await client.waitFor(/^A2 /m);
        assert.match(client.buffer, /^A2 NO \[TEMPFAIL\]/m);

        client.send(`A3 AUTHENTICATE PLAIN ${Buffer.from('\0response\0pass').toString('base64')}\r\n`);
        await client.waitFor(/^A3 /m);
        assert.match(client.buffer, /^A3 NO \[UNAVAILABLE\] Temporary failure, try again later/m);

        assert.doesNotMatch(client.buffer, /10\.0\.0\.5|BAD/, 'the fault text must stay in the log');
        client.socket.destroy();
    } finally {
        await closeServer(server);
    }
});

test('handoff: an internal fault is answered with a generic NO, its text stays in the log', async () => {
    // The proxy's own auth boundary used to hand a fault (a Redis error, a missing OAuth2 app,
    // an unreachable upstream) back to imap-core as it was, so its message reached the client.
    const records = [];
    const handler = createProxyAuthHandler({
        onAuth: async login => {
            if (login.username === 'fault') {
                throw new Error('Connection to 10.0.0.5:6379 lost');
            }
            return { accountData: { account: 'acct-123' }, imapConfig: { host: 'upstream' } };
        },
        createProxy: async () => {
            throw new Error('connect ECONNREFUSED 192.0.2.10:993');
        },
        logger: fakeLogger(records),
        serverLogger: fakeLogger(records),
        metrics: () => false,
        logRaw: false
    });
    const { server, port } = await startServer({}, handler);
    try {
        const client = connectClient(port);
        await client.waitFor(/\* OK /);

        // the credential check itself failed
        client.send(`A1 AUTHENTICATE PLAIN ${Buffer.from('\0fault\0pass').toString('base64')}\r\n`);
        await client.waitFor(/^A1 /m);
        assert.match(client.buffer, /^A1 NO \[UNAVAILABLE\] Temporary failure, try again later\r\n/m);

        // the upstream connection failed
        client.send('A2 LOGIN user pass\r\n');
        await client.waitFor(/^A2 /m);
        assert.match(client.buffer, /^A2 NO \[UNAVAILABLE\] Temporary failure, try again later\r\n/m);

        assert.doesNotMatch(client.buffer, /10\.0\.0\.5|192\.0\.2\.10|BAD/);
        assert.ok(records.some(r => r.level === 'error' && r.err && /10\.0\.0\.5/.test(r.err.message)));
        assert.ok(records.some(r => r.level === 'error' && r.err && /192\.0\.2\.10/.test(r.err.message)));
        client.socket.destroy();
    } finally {
        await closeServer(server);
    }
});

test('handoff: an upstream opened for a login that then fails is closed', async () => {
    // The upstream session is opened before the CAPABILITY untagged response is compiled, and a
    // failure there refused the client while the upstream stayed open until the server idled it out
    const records = [];
    let closed = 0;
    const handler = createProxyAuthHandler({
        onAuth: async () => ({ accountData: { account: 'acct-123' }, imapConfig: { host: 'upstream' } }),
        createProxy: async () => ({
            readSocket: new PassThrough(),
            writeSocket: new PassThrough(),
            imapClient: {
                // a capability list the compiler can not render
                get rawCapabilities() {
                    throw new Error('unexpected capability response');
                },
                close() {
                    closed++;
                }
            }
        }),
        logger: fakeLogger(records),
        serverLogger: fakeLogger(records),
        metrics: () => false,
        logRaw: false
    });
    const { server, port } = await startServer({}, handler);
    try {
        const client = connectClient(port);
        await client.waitFor(/\* OK /);
        client.send('A1 LOGIN user pass\r\n');
        await client.waitFor(/^A1 /m);
        assert.match(client.buffer, /^A1 NO /m);
        assert.equal(closed, 1, 'the upstream session is closed');
        client.socket.destroy();
    } finally {
        await closeServer(server);
    }
});

test('an error on a freshly accepted socket is absorbed until a handler takes over', () => {
    // Without the PROXY protocol the accepted socket is handed over a tick later, and until then
    // nothing listened for errors on it: a reset landing in that window was an uncaught 'error'
    // that took down the worker and every session it was proxying.
    const { EventEmitter } = require('node:events');
    const server = new IMAPServer({ secure: false, disableSTARTTLS: true, proxyMode: true, logger: false });
    const socket = Object.assign(new EventEmitter(), { remoteAddress: '192.0.2.1' });

    assert.equal(server._acceptSocket(socket), true);
    assert.doesNotThrow(() => socket.emit('error', Object.assign(new Error('read ECONNRESET'), { code: 'ECONNRESET' })));
    socket.emit('close');
    assert.equal(server._socketCount, 0);
});

test('implicit TLS: a client that never completes the handshake is disconnected', async () => {
    // The PROXY header timeout is cleared once the header is read and the session's own socket
    // timeout only starts after the handshake, so a client that connected and sent nothing held
    // its socket and its maxConnections slot for good.
    const { createSelfSignedCertificate } = require('../lib/tls/self-signed');
    const { cert, privateKey } = await createSelfSignedCertificate({ hostnames: ['localhost'], keyType: 'ec' });
    const { server, port } = await startServer({ secure: true, key: privateKey, cert, tlsHandshakeTimeout: 200 });
    const errors = [];
    server.on('error', err => errors.push(err));
    try {
        const silent = connectClient(port);
        await silent.waitClosed(2000);
        assert.ok(
            errors.some(err => /TLS handshake timed out/.test(err.message) && err.report === false),
            'the timeout is reported as a quiet client-side failure'
        );

        const deadline = Date.now() + 2000;
        while (server._socketCount && Date.now() < deadline) {
            await new Promise(r => setTimeout(r, 20));
        }
        assert.equal(server._socketCount, 0, 'the connection slot is released');
    } finally {
        await closeServer(server);
    }
});

test('a chunk full of pipelined commands is answered without growing the stack', async () => {
    // Each synchronously completing command used to re-enter the parser from inside itself, so
    // one 28 KB write of NOOPs overflowed the stack and the RangeError, raised inside the socket
    // data handler, took the proxy worker down for everyone
    const { server, port } = await startServer();
    try {
        const client = connectClient(port);
        await client.waitFor(/\* OK /);
        const count = 5000;
        client.send('a NOOP\r\n'.repeat(count) + 'B1 CAPABILITY\r\n');
        await client.waitFor(/^B1 OK/m, 20000);
        assert.equal(client.buffer.split('a OK').length - 1, count);
        client.socket.destroy();
    } finally {
        await closeServer(server);
    }
});

test('the text of one command is bounded across its literal segments', async () => {
    // The per-line cap is 1 MB, and a command may announce 32 literals before login: every
    // segment ending in {N} was appended to the same payload, so one unauthenticated connection
    // could hold about 33 MB while trickling its last line
    const { server, port } = await startServer();
    try {
        const client = connectClient(port);
        await client.waitFor(/\* OK /);
        const segment = '"' + 'x'.repeat(700 * 1024) + '" {1}\r\n';
        client.send('A1 ID (' + segment);
        await client.waitFor(/\+ Go ahead/, 10000);
        client.send('a' + segment);
        await client.waitFor(/^A1 BAD Command too long/m, 10000);
        assert.equal(client.buffer.split('+ Go ahead').length - 1, 1, 'no continuation for the segment that crossed the bound');

        // the refused command is dropped entirely, the next line is a new command
        client.send('A2 NOOP\r\n');
        await client.waitFor(/^A2 OK/m);
        client.socket.destroy();
    } finally {
        await closeServer(server);
    }
});

test('a line trickled in small segments is scanned once, not once per segment', () => {
    // Every segment used to rebuild `remainder + chunk` and scan it from the start, quadratic in
    // the line length (1 MB in 100 byte segments cost about half a second of the worker's time)
    const { IMAPStream } = require('../lib/imapproxy/imap-core/lib/imap-stream');
    const time = bytes => {
        const parser = new IMAPStream();
        const lines = [];
        parser.oncommand = (command, next) => {
            lines.push(command.value.length);
            next();
        };
        const start = process.hrtime.bigint();
        const piece = 'x'.repeat(100);
        let sent = 0;
        for (; sent < bytes; sent += piece.length) {
            parser.write(piece);
        }
        parser.write('\r\n');
        assert.deepEqual(lines, [sent]);
        return Number(process.hrtime.bigint() - start) / 1e6;
    };
    const small = time(256 * 1024);
    const large = time(512 * 1024);
    assert.ok(large < 500, `${large.toFixed(1)} ms for 512 KB in 100 byte segments`);
    assert.ok(large <= Math.max(small * 3, 50), `${small.toFixed(1)} ms -> ${large.toFixed(1)} ms when doubled`);

    // and a line that never ends is still refused at the cap
    const parser = new IMAPStream({ maxLineLength: 1000 });
    parser.oncommand = () => assert.fail('nothing to parse');
    const failure = new Promise(resolve => parser.once('error', resolve));
    for (let i = 0; i < 11; i++) {
        parser.write('y'.repeat(100));
    }
    return failure.then(failed => assert.match(failed.message, /Command line too long/));
});

test('a login pipelined behind an AUTHENTICATE still in flight is refused', async () => {
    // AUTHENTICATE without an initial response resumes the parser to read the SASL line, so the
    // commands pipelined behind it used to run while its credential check was still going: every
    // success opened its own upstream session and the client socket ended up attached to several
    let inFlight = 0;
    let peak = 0;
    const { server, port } = await startServer({ proxyMode: false }, (auth, session, callback) => {
        inFlight++;
        peak = Math.max(peak, inFlight);
        setTimeout(() => {
            inFlight--;
            callback(null, { response: 'NO', code: 'AUTHENTICATIONFAILED', message: 'Invalid credentials' });
        }, 300);
    });
    try {
        const client = connectClient(port);
        await client.waitFor(/\* OK /);
        const sasl = Buffer.from('\x00user\x00pass').toString('base64');
        client.send(`A1 AUTHENTICATE PLAIN\r\n${sasl}\r\nA2 AUTHENTICATE PLAIN\r\n${sasl}\r\nA3 LOGIN user pass\r\n`);
        await client.waitFor(/^A3 NO Authentication already in progress/m);
        assert.match(client.buffer, /^A2 NO Authentication already in progress/m);
        assert.doesNotMatch(client.buffer, /^A1 /m, 'the first check is still running');
        await client.waitFor(/^A1 NO \[AUTHENTICATIONFAILED\]/m);
        assert.equal(peak, 1, 'one credential check at a time');

        // once the first attempt is answered the connection accepts another
        client.send('A4 LOGIN user pass\r\n');
        await client.waitFor(/^A4 NO \[AUTHENTICATIONFAILED\]/m);
        client.socket.destroy();
    } finally {
        await closeServer(server);
    }
});

// A NIL where LOGIN declares a string, or inside an ID list, used to dereference null in the
// handler. On a stream continuation (a command after another in the same chunk, or after a
// literal) nothing caught the throw and the worker exited, taking every proxied session with it.
// This test process would die the same way if the exception escaped.
for (const [name, chunks, expected] of [
    ['LOGIN NIL NIL after another command', ['A0 NOOP\r\nA1 LOGIN NIL NIL\r\n'], /^A1 BAD Invalid arguments/m],
    ['LOGIN with a literal then NIL', ['A1 LOGIN {1}\r\n', 'x NIL\r\n'], /^A1 BAD Invalid arguments/m],
    ['LOGIN with a list for the user', ['A0 NOOP\r\nA1 LOGIN (a) b\r\n'], /^A1 BAD Invalid arguments/m],
    ['ID with NIL entries', ['A0 NOOP\r\nA1 ID (NIL NIL "name" NIL)\r\n'], /^A1 OK/m]
]) {
    test(`a NIL argument (${name}) is answered and a handed-off session survives`, async () => {
        const { handler, state } = makeHandoff();
        const { server, port } = await startServer({}, handler);
        try {
            const victim = connectClient(port);
            await victim.waitFor(/\* OK /);
            victim.send('V1 LOGIN user pass\r\n');
            await victim.waitFor(/^V1 OK/m);

            const attacker = connectClient(port);
            await attacker.waitFor(/\* OK /);
            for (const [i, chunk] of chunks.entries()) {
                if (i) {
                    // a literal's data is sent once the server asks for it
                    await attacker.waitFor(/^\+ /m);
                }
                attacker.send(chunk);
            }
            await attacker.waitFor(expected);

            // the connection keeps working, and so does the listener and the proxied session
            attacker.send('A2 NOOP\r\n');
            await attacker.waitFor(/^A2 OK/m);
            const fresh = connectClient(port);
            await fresh.waitFor(/\* OK /);
            victim.send('V2 NOOP\r\n');
            assert.ok(await waitUntil(() => state.upstreamReceived.includes('V2 NOOP\r\n')));
            assert.equal(victim.closed, false);

            for (const c of [victim, attacker, fresh]) {
                c.socket.destroy();
            }
        } finally {
            await closeServer(server);
        }
    });
}

test('a handler that throws is answered with BAD instead of stopping the worker', async () => {
    const { server, port } = await startServer({});
    const noop = require('../lib/imapproxy/imap-core/lib/commands/noop');
    const original = noop.handler;
    noop.handler = () => {
        throw new Error('handler fault');
    };
    try {
        const client = connectClient(port);
        await client.waitFor(/\* OK /);
        client.send('A0 CAPABILITY\r\nA1 NOOP\r\n');
        await client.waitFor(/^A1 BAD Invalid arguments/m);
        assert.doesNotMatch(client.buffer, /handler fault/);
        client.send('A2 CAPABILITY\r\n');
        await client.waitFor(/^A2 OK/m);
        client.socket.destroy();
    } finally {
        noop.handler = original;
        await closeServer(server);
    }
});

test('handoff: a session whose credential is revoked is closed with a BYE, a failed recheck keeps it', async () => {
    let answer = true;
    const asked = [];
    const { handler } = makeHandoff({
        recheck: async auth => {
            asked.push(auth);
            if (answer instanceof Error) {
                throw answer;
            }
            return answer;
        },
        recheckInterval: 60 * 60 * 1000
    });
    const { server, port } = await startServer({}, handler);
    try {
        const first = connectClient(port);
        const second = connectClient(port);
        await first.waitFor(/\* OK /);
        await second.waitFor(/\* OK /);
        first.send('A1 LOGIN user pass\r\n');
        second.send('B1 LOGIN user pass\r\n');
        await first.waitFor(/^A1 OK/m);
        await second.waitFor(/^B1 OK/m);
        assert.ok(await waitUntil(() => handler.activeSessions.size === 2));

        // a fault while re-checking says nothing about the credential
        answer = new Error('redis down');
        await handler.recheckSessions();
        assert.equal(handler.activeSessions.size, 2);
        assert.equal(first.closed, false);

        // sessions of one credential share one answer
        asked.length = 0;
        answer = true;
        await handler.recheckSessions();
        assert.equal(asked.length, 1);
        assert.deepEqual(asked[0], { username: 'user', password: 'pass' });

        // a change naming another account leaves these sessions alone
        answer = false;
        await handler.recheckSessions({ account: 'someone-else' });
        assert.equal(handler.activeSessions.size, 2);

        await handler.recheckSessions({ account: 'user' });
        await first.waitFor(/\* BYE Credentials are no longer valid/);
        await first.waitClosed();
        await second.waitClosed();
        assert.equal(handler.activeSessions.size, 0);
    } finally {
        await closeServer(server);
    }
});

// A command refused at its literal stayed the current one, so the next line was joined to it and ran
// with no handler, which stopped the worker with every session on it
test('a line after a refused command starts a new command', async () => {
    const { server, port } = await startServer({});
    const bystander = connectClient(port);
    const client = connectClient(port);
    try {
        await bystander.waitFor(/\* OK /);
        await client.waitFor(/\* OK /);
        // in one write, so that the second line is read from the same chunk
        client.send('A1 FOO "x{5}\r\n"\r\n');
        await client.waitFor(/^A1 BAD Unknown command/m);
        client.send('A2 NOOP\r\nA3 FOO "x{5}\r\n"\r\n');
        await client.waitFor(/^A3 BAD Unknown command/m);
        client.send('A4 NOOP\r\n');
        await client.waitFor(/^A4 OK/m);
        bystander.send('B1 NOOP\r\n');
        await bystander.waitFor(/^B1 OK/m);
        // neither was the line taken for a part of the command
        assert.doesNotMatch(client.buffer, /A1 OK/);
    } finally {
        client.socket.destroy();
        bystander.socket.destroy();
        await closeServer(server);
    }
});
