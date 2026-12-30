'use strict';

// A client that pipelines commands before login and never reads the answers must stop being read,
// so the output held for it stays small, and must get every answer once it reads again.

const test = require('node:test');
const assert = require('node:assert').strict;
const net = require('node:net');
const { setTimeout: sleep } = require('node:timers/promises');

const { IMAPServer } = require('../lib/imapproxy/imap-core/index.js');

const COMMANDS = 60000;

// name, command, final answer line
const CASES = [
    ['accepted command', 'a CAPABILITY\r\n', /a OK CAPABILITY completed\r\n/g],
    ['refused literal', 'a'.repeat(100) + ' APPEND x {5}\r\n', /a BAD APPEND not allowed now\r\n/g]
];

for (const [name, command, answer] of CASES) {
    test(`output for a client that does not read is bounded: ${name}`, async () => {
        const server = new IMAPServer({ secure: false, disableSTARTTLS: true, proxyMode: true, logger: false, id: { name: 'Test' } });
        server.on('error', () => false);
        await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
        const client = net.connect(server.server.address().port, '127.0.0.1');
        client.on('error', () => false);
        try {
            client.pause();
            while (!server.connections.size) {
                await sleep(10);
            }
            const [connection] = server.connections;
            client.write(command.repeat(COMMANDS));

            // wait until the server makes no further progress
            let previous = -1;
            while (connection._socket.bytesRead !== previous) {
                previous = connection._socket.bytesRead;
                await sleep(300);
            }
            const bytes = connection._socket.writableLength + connection.writeStream.readableLength;
            const objects = connection.writeStream.writableLength;
            assert.ok(bytes < 256 * 1024, `${bytes} bytes pending`);
            assert.ok(objects <= 16, `${objects} response objects pending`);

            // reading again resumes the session and loses nothing
            let count = 0;
            let tail = '';
            await new Promise(resolve => {
                client.on('data', chunk => {
                    const text = tail + chunk.toString('latin1');
                    let end = 0;
                    for (const match of text.matchAll(answer)) {
                        count++;
                        end = match.index + match[0].length;
                    }
                    tail = text.slice(end);
                    if (count >= COMMANDS) {
                        resolve();
                    }
                });
                client.resume();
            });
            assert.equal(count, COMMANDS);
        } finally {
            client.destroy();
            await new Promise(resolve => server.close(resolve));
        }
    });
}
