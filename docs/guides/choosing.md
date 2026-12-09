# WAG, ID-JAG or CIMD?

Three specifications let an authorization server (AS) accept a caller it has
never registered. They answer different questions, and an AS often needs more
than one.

| | **WAG** | **ID-JAG** | **CIMD** |
|---|---|---|---|
| Question it answers | *Which agent is this?* | *Which person is this client acting for?* | *Which client (app) is this?* |
| Who vouches | The agent platform's Workload Identity Provider | The person's enterprise identity provider (IdP), after single sign-on | The client itself, by publishing a document at its `client_id` URL |
| What arrives at your token endpoint | A JWT grant (`typ: oauth-wag+jwt`), no client authentication | A JWT grant (`typ: oauth-id-jag+jwt`) **plus** client authentication | A `client_id` that is an `https` URL, and `private_key_jwt` or no client authentication |
| You register once | The platform's issuer | The IdP's issuer (one tenant of it) | Nothing (optionally an allow-list of client hosts) |
| Typical caller | An autonomous agent working as itself | An AI app or agent working for a signed-in employee | Any OAuth client, including MCP clients |
| Status | Live in Claude today (public beta in Claude Tag, private beta in Claude Managed Agents); described in an individual Internet-Draft at the IETF ([draft-carleton-workload-authz-grant](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant)) | An OAuth Working Group Internet-Draft ([draft-ietf-oauth-identity-assertion-authz-grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/)), profiled by MCP [Enterprise-Managed Authorization](https://github.com/modelcontextprotocol/ext-auth) | An OAuth Working Group Internet-Draft ([draft-ietf-oauth-client-id-metadata-document](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/)), used by MCP for client registration |

None of the three is an RFC yet; all three are drafts that may still change.
oauth-wag implements WAG draft-02, ID-JAG draft-06 and CIMD draft-03.

## When to use which

**An agent acts as itself** — a scheduled job, a background agent, a bot with
its own permissions. Accept **WAG**. The access token belongs to the agent
(`iss` + `tenant` + `sub`), not to any person.

**An agent or app acts for a person in a company** — "Claude, using Pat's
access to the ticket tracker". Accept **ID-JAG**. The company's IdP has already
decided that this client may act for Pat at your service; you check the grant,
check that the client presenting it is the one the IdP named, and map Pat to
your local account. The access token belongs to Pat, used through that client.

**You need to know which app is calling** without a registration step — for
authorization-code logins, for client authentication when an ID-JAG arrives,
or for audit. Accept **CIMD** client identifiers. The client's URL is its
identity; its document supplies its name, redirect URIs and keys.

They combine:

* **ID-JAG + CIMD** is the MCP enterprise pattern: the client authenticates
  with `private_key_jwt` using keys from its Client ID Metadata Document, then
  presents the ID-JAG; the ID-JAG's `client_id` is that URL.
* **WAG + ID-JAG** on one token endpoint: the grant's `typ` decides which
  verifier runs (`oauth_wag.dispatch` and its equivalents). Nothing else is
  ever used to guess the grant type.

## What each one does not do

* **WAG** does not identify a person. If an agent needs a person's
  permissions, that is ID-JAG (or an ordinary OAuth login).
* **ID-JAG** does not identify the agent separately from the client: the draft
  says a client is "not a substitute for actor identity". The `act` claim is
  passed through, not interpreted.
* **CIMD** proves control of a URL, not trustworthiness. Anyone can publish a
  document; decide with an allow-list or your own policy which clients may do
  what, and show users the client's host name.

## In oauth-wag

| Package | Python | TypeScript | Rust | Go |
|---|---|---|---|---|
| WAG | `oauth_wag` | `oauth-wag` | `oauth_wag` | `.../go/wag`, `.../go/config` |
| ID-JAG | `oauth_wag.idjag` | `oauth-wag/idjag` (coming) | `oauth_wag::idjag` (coming) | `.../go/idjag` |
| CIMD | `oauth_wag.cimd` | `oauth-wag/cimd` (coming) | `oauth_wag::cimd` (coming) | `.../go/cimd` |

ID-JAG and CIMD are on `main` for Python and Go and not yet in a release; the
TypeScript and Rust modules follow.

All of them share one core (JWT parsing, issuer keys, clock rules, replay
protection) and one set of language-neutral test vectors. The behaviour is
specified in [the WAG contract](../design.md), [the ID-JAG
contract](../design-idjag.md) and [the CIMD contract](../design-cimd.md).
