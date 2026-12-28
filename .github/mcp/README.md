# MCP registry entries

Listings for the [official MCP registry](https://registry.modelcontextprotocol.io/), which other MCP directories copy from.

| File | Listing |
| --- | --- |
| `emailengine.json` | EmailEngine itself, as the Docker image people run |
| `documentation.json` | The public documentation server at `mcp.emailengine.app` |

Both names start with `app.emailengine/`, which the registry gives only to whoever controls the emailengine.app domain. The Docker image carries the label `io.modelcontextprotocol.server.name` with the same name, so `emailengine.json` can be published only for a release whose image has the label.

## Publish

1. Install the [`mcp-publisher`](https://github.com/modelcontextprotocol/registry/releases) command.
2. Once: create a key, and add the TXT record the second command prints to emailengine.app itself, not to a subdomain. Keep `key.pem` out of the repository.

    ```bash
    openssl genpkey -algorithm Ed25519 -out key.pem
    echo "v=MCPv1; k=ed25519; p=$(openssl pkey -in key.pem -pubout -outform DER | tail -c 32 | base64)"
    ```

3. Sign in, and publish the documentation server. Raise its `version` when the entry changes.

    ```bash
    MCP_PRIVATE_KEY="$(openssl pkey -in key.pem -noout -text | sed -n '/priv:/,/pub:/p' | sed '1d;$d' | tr -d ' :\n')" \
        mcp-publisher login dns --domain emailengine.app
    mcp-publisher publish .github/mcp/documentation.json
    ```

4. Publish EmailEngine for the current release. The version in the file is a placeholder.

    ```bash
    V=$(node -p "require('./package.json').version")
    sed "s/0\.0\.0/$V/g" .github/mcp/emailengine.json > /tmp/server.json
    mcp-publisher publish /tmp/server.json
    ```
