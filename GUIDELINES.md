# Writing a server

How the servers of this repository are designed, so that an assistant using
them does the right thing, and cannot do much harm when it does not. Every new
bundle follows these rules; existing bundles move to them at their next
version.

The idea: a tool gives the assistant a capability, not judgment. The server
brings the judgment it can: it says what each tool does and how to use it, and
it enforces in code the rules that matter most. Text guides, code protects.

## 1. Read and write

- Every tool is either a read or a change. Reads change nothing and are always
  available. Changes are only listed when the user turned on the bundle's
  "Allow changes" setting (`allow_write`, off by default), and the HTTP client
  refuses any request that changes something when it is off, whatever the tool.
- A request that only asks the device something (a firmware check, a test) is a
  read, even when the API uses POST: mark it as such explicitly at the call.
- No generic tool that calls any path of the API. Each tool does one thing,
  with typed arguments, so that access can be granted tool by tool.
- Annotations: `readOnlyHint` on reads; `destructiveHint`, `idempotentHint` on
  changes, matching what they really do.

## 2. Server instructions

The `instructions` of the server (sent at initialization) say, in a few
sentences: what the server reaches, that changes apply at once to the live
system, and the rules of the domain. There are two texts: one for read-only,
one when changes are allowed. Rules are short and numbered, for example:

1. Before a change that cuts access, say what it cuts and for how long, and
   get the user's agreement.
2. Do risky operations as a plan, shown to the user, then applied one step at
   a time, checking the result between steps.
3. Name what can cut the assistant itself off (a gateway, the host of the MCP
   gateway) and do it last, only when the user can reach the system another way.
4. Respect the limits set by the user (maintenance window); never ask the user
   to loosen them to go faster.

## 3. Tool descriptions

The description of a change says, in this order, whatever applies:

- **EFFECT**: what it does and what it cuts, for whom, for how long.
- **BEFORE**: what to read or check first, what to tell the user.
- **RULES**: what the server enforces (it is refused otherwise).
- **AFTER**: how to check the result.
- Which tool to prefer when there is a safer path ("Prefer plan_upgrades").

A read says what it returns and when to use it ("Read this before any
upgrade"). Answers can guide the next step too: a `next` field saying what to
do now, an `effect` field repeating what the change cuts.

## 4. Guardrails in code

What would be costly to get wrong is enforced by the server, not left to the
text. The answer of a refusal starts with `refused:` and says why and what to
do instead. `shared/guards.py` holds the common pieces: `Window`, `confirm`,
`confirm_all`, `Refused`, `describe` (descriptions of changes), `rules`
(instructions) and the rules every server repeats (`RULE_AGREEMENT`,
`RULE_READ_FIRST`, `RULE_WINDOW`).

- **Confirmation**: a change that cuts access takes a `confirm` argument that
  repeats the name (or identifier) of its target, given once the user agreed.
  It is checked against the target, so a wrong target is refused.
- **Plan then apply**: for operations in several steps, a read tool builds the
  plan (ordered steps, effect of each, the `confirm` value expected) and
  returns its id; a change tool applies only the next step of that plan. Plans
  expire after a few hours.
- **Order**: the server orders the steps (what cuts least first) and refuses a
  step out of order.
- **One at a time**: a step starts only once the previous one finished and the
  target is back; a failed step stops the plan.
- **Maintenance window**: a setting (`maintenance_window`, e.g.
  `01:00-06:00 Europe/Paris`, empty: any time) outside which the riskiest
  changes are refused.
- **No hidden values**: secrets are never returned (see `scrub` in
  `shared/mcp_stdio.py`).

State kept in the server (plans, the change in progress) lives in memory: it is
lost on restart, which is safe since a plan can be made again.

### Generated bundles

The generated OVHcloud bundles (`shared/ovh_api.py`) get the risk of each
change from `scripts/gen_ovh.py` (`RISKS` of the family, matched on the path):
its effect, whether it takes `confirm` (the last path parameter: the object,
else the service) and whether it is refused outside the maintenance window.

The generated Omada bundles (`shared/omada_openapi.py`) cannot name each
change by hand, so the rules come from the family of the operation (`RISKS`,
matched on its name): the effect goes into the description; deletions and
the families that can cut access take `confirm` (the id of the object, or the
name of the tool for a setting); the family that can cut the Internet is
refused outside the maintenance window.

## 5. Connections to the device

A server sends a password, a key or a token to the device it drives. Whoever
reads that connection gets the same rights as the server, so the connection is
protected by default, for every user and every network, not only the
author's.

- **HTTPS through `shared/tls.py`**: every client builds its connection with
  `tls.client(url, verify, fingerprint)`. No `ssl.CERT_NONE`,
  `check_hostname = False` or unverified context anywhere else (a test
  enforces it).
- **Checked by default**: the setting `verify_ssl` defaults to `true` and the
  server reads an empty value as `true` (`tls.parse_flag(value, True)`).
- **Pinning, not "verify off"**: devices often have a self-signed
  certificate, or one issued for another name (a NAS reached by its IP). The
  answer is the setting `cert_fingerprint` (SHA-256), which accepts that
  certificate only. Turning the check off stays possible but is never the
  advice given in the descriptions.
- **Errors that help**: a failed check says why and gives the fingerprint the
  device presented (`tls.explain`), so the user can compare it with the one
  the device displays before pinning it.
- **No downgrade**: a pinned connection does not follow a redirect to http.
- **Certificates that rotate**: a certificate renewed every few months (Let's
  Encrypt) is not pinned; the server is reached by the name in the
  certificate, with the check on.
- **Plain http** is accepted only when the device offers nothing else; the
  description of the address setting says so.
- **Existing installations**: changing a default never breaks a server
  already installed (the gateway keeps the values entered); the changelog
  says what to set to benefit from it.

## 6. Answers

- Compact JSON (`compact`): empty values left out, except lists whose
  emptiness says something (`entries`).
- Long reads say what they cover: period asked, lines read, whether the end was
  reached, and why the reading stopped.
- Errors from the device are described in words, never `error (None)`.

## 7. Tests and versions

- Each bundle has tests against a fake device: reads, every change with the
  request it sends, every guardrail refusing what it must refuse.
- A bundle's version follows semver; every version has its entry in the
  bundle's `catalog.json` changelog, in English and in French.
- A new bundle starts at `0.1.0`. It goes to `1.0.0` only after real use on
  a device, not when its tests pass.
- A risky change (new changes, firmware, a rewrite of the connection) is
  published first as a pre-release (`3.5.0-beta.1`, then `-beta.2`...), and
  as the release (`3.5.0`) once it has run on a real device. MCP Gateway
  orders them right (3.4.0 < 3.5.0-beta.1 < 3.5.0) and offers each one as
  an update.
- `"stage"` in the bundle's `catalog.json` says how far it is tested:
  `experimental` (written and tested against fakes), `beta` (in real use,
  changes still moving) or `stable`. MCP Gateway shows it on the card.

## 8. What goes in `servers/`

This repository holds the code of its bundles, and no third-party code.
`servers/` only takes:

- the MCP reference servers (`modelcontextprotocol/servers`);
- connection helps for self-hosted remote servers (a Home Assistant, a
  server on a local network): the official MCP Registry accepts only remote
  servers reachable from the Internet, so their editors cannot publish such
  an entry themselves. An entry is removed once its editor publishes one.

Any other third-party server is added in MCP Gateway from its own GitHub
repository (its `server.json`, or its README), and a public remote server
from the official MCP Registry.

## Where the bundles stand

| Bundle | Rules in instructions and descriptions | `confirm` | Maintenance window | Plan then apply |
|---|---|---|---|---|
| omada | yes | reboot, firmware, upgrade plan, manual upgrade | reboot, firmware | firmware, manual firmware |
| omada-network | yes, by family | deletions and changes that can cut access | WAN and Internet changes | no |
| freebox | yes | Wi-Fi off, port forwarding off or deleted, blocking, parental denied, reboot | reboot | no |
| synology | yes | block_ip (and local or too wide addresses refused) | no reboot or upgrade tool | no |
| ovh-domains | yes, by family | deletions, record and redirection changes, name servers, DNSSEC, DS and glue records, zone reset, import, restore | name servers, DNSSEC, DS and glue records, zone reset, import, restore | no |
| ovh-web-hosting | yes, by family | deletions, restores, runtime and PHP, attached domains, SSL, users and passwords | restores, runtime and PHP, environment | no |
| ovh-email | yes, by family | deletions, passwords, delegations, redirections, filters, replies, MX filter | MX filter, mailbox migration | no |

## Checklist for a new server

- [ ] Reads and changes split, changes behind `allow_write`, HTTP client refusing changes when off
- [ ] No generic API tool
- [ ] Two instruction texts, with the rules of the domain (`guards.rules`)
- [ ] Descriptions of changes: EFFECT, BEFORE, RULES, AFTER (`guards.describe`)
- [ ] `confirm` on every change that cuts access
- [ ] Plan then apply, ordered, one step at a time, for operations in several steps
- [ ] Maintenance window setting if the server can reboot or upgrade something
- [ ] Tests for every guardrail
- [ ] Connections as in section 5: `shared/tls.py`, `verify_ssl` on by default, `cert_fingerprint` setting
- [ ] Changelog entry, en and fr
- [ ] Version `0.1.0` and `"stage": "experimental"` for a new bundle; a pre-release for a risky change
