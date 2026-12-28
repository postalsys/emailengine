# MCP registry entries

Listings in the [official MCP registry](https://registry.modelcontextprotocol.io/), which other MCP directories copy from. Only the text of these files is published.

| File | Listing | What it offers |
| --- | --- | --- |
| `emailengine.json` | EmailEngine | A link to <https://emailengine.app/email-mcp-server>, which explains the setup |
| `documentation.json` | The documentation server | The address `mcp.emailengine.app`, which works at once and needs no account |

**Do not add a `packages` or `remotes` section to `emailengine.json`.** They tell an MCP client that it can start or reach the server by itself. EmailEngine needs Redis, a license or trial, a connected mailbox and the MCP endpoint switched on first, so an install button could only fail. The registry has the link-only form for software like this.

## When to publish

A published version cannot be edited, only hidden or followed by a newer one. Publish again only when the text or the link changes, not for every EmailEngine release. Raise `version` each time:

- `emailengine.json`: the EmailEngine release that is current that day
- `documentation.json`: the next version of its own (1.0.1, 1.1.0)

## Publish

Both names start with `app.emailengine/`, which belongs to whoever controls the emailengine.app domain. The proof is a TXT record on emailengine.app that starts with `v=MCPv1`, and Andris has the private key for it. Never store the key in this repository.

On macOS, use OpenSSL 3 from Homebrew (`$(brew --prefix openssl@3)/bin/openssl`), because the built-in `openssl` cannot read an Ed25519 key.

```bash
MCP_PRIVATE_KEY="$(openssl pkey -in key.pem -noout -text | sed -n '/priv:/,/pub:/p' | sed '1d;$d' | tr -d ' :\n')" \
    mcp-publisher login dns --domain emailengine.app
mcp-publisher validate .github/mcp/emailengine.json
mcp-publisher publish .github/mcp/emailengine.json
```
