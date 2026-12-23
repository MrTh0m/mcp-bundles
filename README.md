# MCP bundles

A library of [MCP](https://modelcontextprotocol.io) servers packaged as
[MCP Bundles](https://github.com/modelcontextprotocol/mcpb) (`.mcpb`), the
packaging format of the MCP project for local servers: a zip with the server
code and a `manifest.json` that says how to run it and what to ask the user.

| Bundle | What it does | Writes |
|---|---|---|
| [TP-Link Omada](bundles/omada) | Omada SDN controller through its official Open API: sites, devices, clients, WAN, Wi-Fi networks, events, alerts; clients, devices, switch ports and PoE, SSIDs, LEDs, firmware | optional, off by default |
| [TP-Link Omada Network](bundles/omada-network) | Network settings of an Omada site, one tool per Open API operation: LAN and VLANs, WAN, routing, NAT and port forwarding, DHCP, DNS, DDNS, IPTV, mDNS, VRRP, OSPF | optional, off by default |
| [TP-Link Omada VPN](bundles/omada-vpn) | VPN of an Omada site, one tool per Open API operation: site to site and client to site VPN (IPsec, L2TP, PPTP, OpenVPN), IPsec failover, SSL VPN, WireGuard, remote access, SD-WAN, GRE and EoGRE tunnels | optional, off by default |
| [TP-Link Omada Security](bundles/omada-security) | Security settings of an Omada site, one tool per Open API operation: ACL, firewall, IDS/IPS and threats, URL filtering, application control, attack defense, blocked countries, MAC filtering, ARP detection, DHCP snooping, session limits | optional, off by default |
| [Synology](bundles/synology) | Security of a DSM 7 NAS: connection log (sign-ins, failures, blocks), file transfer log, auto block list and settings; block or unblock IP addresses | optional, off by default |
| [Freebox](bundles/freebox) | Freebox OS: connection, box state, history, network devices, Wi-Fi, guest access, DHCP, port forwarding, parental control, switch ports, call log | optional, off by default |
| [OVHcloud Domains & DNS](bundles/ovh-domains) | Domain names and DNS zones of an OVHcloud account, one tool per API operation: records, redirections, DynHost, SOA, history, name servers, DNSSEC, DS and glue records, tasks | optional, off by default |
| [OVHcloud Web Hosting](bundles/ovh-web-hosting) | Web hostings of an OVHcloud account: attached domains, SSL, runtime and PHP, environment variables, databases and dumps, FTP/SSH users, cron, modules, CDN, logs access, tasks | optional, off by default |
| [OVHcloud Email (MX Plan)](bundles/ovh-email) | E-mail of domains at OVHcloud: mailboxes, delegations, redirections, automatic replies, filters, mailing lists, MX filter, tasks | optional, off by default |

The catalog also lists a few servers that are not bundles, described by a
standard `server.json` in [`servers/`](servers). None of their code is in
this repository:

- the **MCP reference servers**, third-party code run with `uvx` or `npx` at a
  pinned version;
- **connection helps** for self-hosted remote servers: nothing runs in the
  gateway, which connects to the server of their editor; the entry says what
  to fill in (URL, token) and where to find it. The official MCP Registry
  accepts only remote servers reachable from the Internet, so the editors of
  these servers cannot publish such an entry themselves.

| Server | Kind | Source |
|---|---|---|
| [Fetch](servers/fetch), [Time](servers/time) | package (pypi) | [MCP reference servers](https://github.com/modelcontextprotocol/servers) |
| [Filesystem](servers/filesystem), [Memory](servers/memory), [Everything](servers/everything) | package (npm) | [MCP reference servers](https://github.com/modelcontextprotocol/servers) |
| [Home Assistant (built-in MCP server)](servers/home-assistant) | connection help | [MCP Server integration](https://www.home-assistant.io/integrations/mcp_server/) |
| [Home Assistant (ha-mcp)](servers/ha-mcp) | connection help | [homeassistant-ai/ha-mcp](https://github.com/homeassistant-ai/ha-mcp) |

To publish a repository of your own in the same format, see
[Publishing servers for MCP Gateway](https://github.com/nidobyte-fr/hassio-addons/blob/main/MCP-Gateway/REPOSITORIES.md).

Other third-party servers are not listed here. In MCP Gateway (0.16.0 or
later), add the GitHub repository of a server in **Repositories**: the
gateway reads its `server.json`, or proposes a configuration from its README
for you to confirm. Public remote servers published by their editors in the
official MCP Registry (GitHub, for instance) are found from the search field
of the catalog. The entries that were here before (Synology NAS by
atom2ueki, GitHub) are followed that way by the servers already installed
from them.

Every bundle uses the Python standard library only (Python 3.10 or later),
reads by default, declares which tools read and which write (MCP annotations
`readOnlyHint` / `destructiveHint`), and hides secrets (Wi-Fi keys, passwords,
tokens) from its answers.

## Use them

**With [MCP Gateway](https://github.com/nidobyte-fr/hassio-addons/tree/main/MCP-Gateway)**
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
Any tool that reads the MCP Registry format can read it.

## In the official MCP Registry

The bundles are also published in the official
[MCP Registry](https://registry.modelcontextprotocol.io) under the namespace
`fr.nidobyte` (`fr.nidobyte/omada`, `fr.nidobyte/freebox`...), proved by the
public key at `https://nidobyte.fr/.well-known/mcp-registry-auth`. The
servers of `servers/` are not: they belong to their authors. A bundle with
`"registry": false` in its `catalog.json` is kept out of the registry (the
Freebox bundle, for now).

Their earlier names (`io.github.mrth0m/<name>`) stay in the `formerNames` of
their catalog entry, so the servers installed under them still find their
updates in MCP Gateway (0.15.0 or later).

Each new bundle version reaches the registry after its GitHub release: the
**Publish new bundle versions to the MCP Registry** job of the CI runs
`scripts/registry.py`, which writes the `server.json` of the versions the
registry does not have yet, then `mcp-publisher` publishes them with the
private key of the `mcp-registry` environment (usable from `main` only).
The registry keeps only its `publisher-provided` metadata, so the changelog
and the field labels stay in this catalog. A version published there never
changes.

URL of the catalog:
`https://raw.githubusercontent.com/nidobyte-fr/mcp-bundles/HEAD/catalog.json`

## Add or change a package or remote server

`servers/<name>/server.json` is a standard
[server.json](https://github.com/modelcontextprotocol/registry/tree/main/docs/reference/server-json):
inputs are environment variables, package arguments, URL variables and
headers, with `{variables}` declared next to them. Its `_meta`
(`io.github.mrth0m.mcp-bundles`) holds what the standard has no place for:
French texts (`summary_fr`, `description_fr`), field labels (`fields`), a
default server name (`defaultName`), tools hidden by default
(`deniedTools`) and the ids of the MCP Gateway templates it replaces
(`replaces`). Package versions are pinned: every Monday the **Package
versions** workflow (`scripts/update_packages.py`) looks for newer stable
versions on PyPI and npm and proposes them in a pull request, with the
checks run on it. Merge it after reading the release notes. By hand: change
`version` in both places and rebuild the catalog.

## Tool index

`scripts/build.py` also writes `tools.json`: the tools of every bundle (name,
title, description, read or write, whether a call takes `confirm`). The
bundle pages of [nidobyte.fr](https://nidobyte.fr/projets/mcp-bundles.html)
list the tools from it. It is checked by `build.py --check` like
`catalog.json`, and is not packed into the bundles.

## Generated Omada bundles

The Omada family bundles (`omada-network`, `omada-vpn`, `omada-security`) are generated
from the Omada Open API description: `scripts/gen_omada.py <family>` writes
`bundles/<family>/server/tools.json`, one tool per operation of the tags of
the family, and the shared `shared/omada_openapi.py` serves them. The
description is read at a pinned commit of the
[Omada Go SDK](https://github.com/Tohaker/omada-go-sdk) (MIT), so the tools
only change when `SPEC_COMMIT` changes; generating needs `pyyaml`, the
bundles do not. The steps of the web wizards of the controller, cellular,
pre-configuration and file import or export operations are left out.

## Generated OVHcloud bundles

`ovh-domains`, `ovh-web-hosting` and `ovh-email` are generated from the
description of the OVHcloud API v1 (`https://eu.api.ovh.com/1.0/<api>.json`):
`scripts/gen_ovh.py <family>` writes `bundles/<family>/server/tools.json`, one
tool per operation, and the shared `shared/ovh_api.py` serves them. The
description is read at a pinned commit of
[api-ovh-node](https://github.com/UrielCh/api-ovh-node) (MIT), which keeps a
copy of these files, so the tools only change when `SPEC_COMMIT` changes;
`--live` reads the current files from OVHcloud instead. Each family gives its
changes a risk (what they can cut, `confirm`, maintenance window). Left out:
deprecated operations, termination, contact change, renewal, outgoing
transfers, boosts, the transfer code of a domain and local SEO.

They sign in either with **application keys** (application key, application
secret and consumer key, created on `https://eu.api.ovh.com/createToken/`
with rights on the paths of the bundle only: `GET` to read, `PUT`, `POST`,
`DELETE` to change) or with a **service account** (OAuth2 client
credentials, rights given by IAM policies), on the `ovh-eu`, `ovh-ca` or
`ovh-us` endpoint.

## Add or change a bundle

Servers follow [GUIDELINES.md](GUIDELINES.md): reads and changes split, rules in the
instructions and descriptions, guardrails in code (confirmation, plan then apply,
order, maintenance window), connections to the device checked by default
(certificate verified, or pinned by fingerprint).

```
bundles/<name>/
  manifest.json              MCPB manifest (v0.3); "tools" is filled by the build
  mcpb-resources/fr-FR.json  translations (MCPB localization)
  catalog.json               extras for the catalog entry (not packed): the
                             changelog (newest first, en and fr), replaces
  server/<name>_mcp.py       the server
shared/mcp_stdio.py          MCP over stdio and secret masking, copied into every bundle
shared/tls.py                HTTPS: certificate checked by default, or pinned by fingerprint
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
   for every new version, then publishes that version in the MCP Registry.
   A published version never changes: if its sources change without a new
   version, the CI fails.

## License

MIT
