'use strict';

// One atomic "write this only while that is still true" for the console tools. They decide from what
// they read, and a server may be running next to them, so every write states what it was decided on
// and Redis checks it in the same step (a Lua script, which nothing else can run in between).

// ARGV is a flat list, so binary values pass through untouched: the number of conditions, then for
// each one its expected reply and its command, then the commands to run. A command is its argument
// count followed by its arguments. An expected reply is "nil" for a missing value, otherwise "=" and
// the value; numbers compare by their decimal form.
const SCRIPT = `
local pos = 1;
local function take()
    local value = ARGV[pos];
    pos = pos + 1;
    return value;
end
local function takeCommand()
    local command = {};
    for i = 1, tonumber(take()) do
        command[i] = take();
    end
    return command;
end
for i = 1, tonumber(take()) do
    local expected = take();
    local reply = redis.call(unpack(takeCommand()));
    if reply == false or reply == nil then
        reply = "nil";
    else
        reply = "=" .. tostring(reply);
    end
    if reply ~= expected then
        return 0;
    end
end
for i = 1, tonumber(take()) do
    redis.call(unpack(takeCommand()));
end
return 1;
`;

function encodeExpected(expected) {
    if (expected === null || expected === undefined) {
        return 'nil';
    }
    return Buffer.isBuffer(expected) ? Buffer.concat([Buffer.from('='), expected]) : `=${expected}`;
}

const encodeCommand = command => [command.length, ...command];

/**
 * Runs `commands` as one transaction when every condition still holds
 * @param {Object} redis
 * @param {Array<{command: Array, equals: (string|number|Buffer|null)}>} conditions - Read commands
 *   with a single reply, and the reply expected; null for a missing value
 * @param {Array<Array>} commands - Write commands, e.g. ['SREM', key, member]
 * @returns {Promise<boolean>} false when a condition did not hold and nothing was written
 */
async function writeIf(redis, conditions, commands) {
    const args = [
        conditions.length,
        ...conditions.flatMap(({ command, equals }) => [encodeExpected(equals), ...encodeCommand(command)]),
        commands.length,
        ...commands.flatMap(encodeCommand)
    ];
    return (await redis.eval(SCRIPT, 0, ...args)) === 1;
}

module.exports = { writeIf };
