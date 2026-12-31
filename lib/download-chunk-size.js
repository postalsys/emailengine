'use strict';

const { getByteSize, readEnvValue } = require('./tools');
const { DEFAULT_DOWNLOAD_CHUNK_SIZE } = require('./consts');

// How much of a message or an attachment one request asks for
const DOWNLOAD_CHUNK_SIZE = getByteSize(readEnvValue('EENGINE_CHUNK_SIZE')) || DEFAULT_DOWNLOAD_CHUNK_SIZE;

module.exports = { DOWNLOAD_CHUNK_SIZE };
