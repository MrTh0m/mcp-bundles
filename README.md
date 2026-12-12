# MCP bundles

A library of [MCP](https://modelcontextprotocol.io) servers packaged as
[MCP Bundles](https://github.com/modelcontextprotocol/mcpb) (`.mcpb`), the
packaging format of the MCP project for local servers: a zip with the server
code and a `manifest.json` that says how to run it and what to ask the user.

| Bundle | What it does | Writes |
|---|---|---|
| [TP-Link Omada](bundles/omada) | Omada SDN controller through its official Open API: sites, devices, clients, WAN, Wi-Fi networks, events, alerts | none |
| [Freebox](bundles/freebox) | Freebox OS: connection, box state, history, network devices, Wi-Fi, guest access, DHCP, port forwarding, parental control, switch ports, call log | optional, off by default |

Every bundle uses the Python standard library only (Python 3.10 or later),
reads by default, declares which tools read and which write (MCP annotations
`readOnlyHint` / `destructiveHint`), and hides secrets (Wi-Fi keys, passwords,
tokens) from its answers.

## Use them

**With [MCP Gateway](https://github.com/MrTh0m/hassio-addons/tree/main/MCP-Gateway)**
(Home Assistant add-on or Docker): this repository is in its list of bundle
repositories by default. Open **+ Add a server**, pick a bundle and click
**Install**: the gateway downloads the `.mcpb` of the release, checks its
SHA-256 against the catalog, unpacks it and asks for the settings of its
manifest. Other repositories built the same way can be added by URL.

**With Claude Desktop** or any MCPB host: download the `.mcpb` of the latest
release of a bundle and open it.

## The catalog

[`catalog.json`](catalog.json) lists the bundles in the shape of the
[MCP Registry API](https://modelcontextprotocol.io/registry/about)
(`GET /v0.1/servers`): one standard `server.json` per bundle, with an `mcpb`
package that points to its GitHub release asset and carries its `fileSha256`.
Any tool that reads the MCP Registry format can read it; the same entries can
be published to the official registry.

URL of the catalog:
`https://raw.githubusercontent.com/MrTh0m/mcp-bundles/HEAD/catalog.json`

## Add or change a bundle

```
bundles/<name>/
  manifest.json              MCPB manifest (v0.3); "tools" is filled by the build
  mcpb-resources/fr-FR.json  translations (MCPB localization)
  server/<name>_mcp.py       the server
shared/mcp_stdio.py          MCP over stdio and secret masking, copied into every bundle
```

1. Change the code, and raise `version` in `manifest.json` and in the
   server (`SERVER_INFO`): the build checks that both agree.
2. `python3 scripts/build.py` builds `dist/*.mcpb` and rewrites
   `catalog.json`. The zips are reproducible: the same sources always give
   the same SHA-256.
3. `python3 -m pytest -q tests` (needs `pytest` and `jsonschema`): server
   tests against fake devices, and each built bundle started from its
   archive.
4. Commit and push to `main`. The CI checks again, validates the manifests
   with the official `mcpb` tool and publishes a release `<name>-v<version>`
   for every new version. A published version never changes: if its sources
   change without a new version, the CI fails.

## License

MIT
