'use strict';

// Run by test/helpers/default-build.js in a child process with calendar and contacts support
// switched off: builds one published surface and prints it as JSON.

const BUILDERS = {
    openapi: () => require('./build-openapi-spec').buildOpenApiSpec(),
    conformance: () => require('./conformance-surface').buildSurface()
};

(async () => {
    const build = BUILDERS[process.argv[2]];
    if (!build) {
        throw new Error(`Unknown surface: ${process.argv[2]}`);
    }
    // exit once the whole document has left: a pipe takes it in chunks, and an exit before that
    // would hand the parent a truncated document
    process.stdout.write(JSON.stringify(await build()), () => process.exit(0));
})().catch(err => {
    process.stderr.write(err.stack);
    process.exit(1);
});
