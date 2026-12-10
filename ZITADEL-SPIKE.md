# ZITADEL spike

This branch replaces Keycloak with [ZITADEL](https://zitadel.com) to
evaluate it as an NS8 OIDC provider against the [single sign-on
contract](https://nethserver.github.io/ns8-core/core/user_domains/#single-sign-on).
It is a spike: it is not meant to be merged. The rest of the README
still describes the Keycloak module of the main branch.

The first test is the federation with Microsoft Entra ID (scenario 2 of
[INSTRUCTIONS.md](INSTRUCTIONS.md)): the account of a federated user
must exist in the NS8 user domain before an application receives its
token, because applications read accounts from LDAP.

## Services

A Podman pod (`idp.service`) holds three containers:

| Unit | Image | Pod port | Host port |
|---|---|---|---|
| `postgres.service` | `postgres:18.6-trixie` | 5432 | none |
| `zitadel.service` | `ghcr.io/zitadel/zitadel:v4.22.0` | 8080 | `TCP_PORT`, routed by Traefik as `h2c://` |
| `zitadel-login.service` | `ghcr.io/zitadel/zitadel-login:v4.22.0` | 3000 | `TCP_PORT + 100`, Traefik path `/ui/v2/login` |

`idp-webhook.service` runs on the host, in the module agent
environment, on `TCP_PORT + 101`. The pod reaches it on its own
loopback interface, forwarded to the host by pasta (`-T`). The extra
ports are a spike shortcut: the module asks for one TCP port.

`zitadel start-from-init` initializes the database and the first
instance at the first start. The instance has two machine users, whose
PATs are written in the `bootstrap` volume: `ns8-agent` (IAM_OWNER, used
by the module scripts) and `login-client` (Login V2).

## Federation flow

1. An application starts a login with the
   `urn:zitadel:iam:org:id:<org>` scope, so Login V2 shows the IdPs of
   the organization of the user domain.
2. The user logs in with Entra ID. Login V2 retrieves the IdP intent: a
   Response execution on
   `zitadel.user.v2.UserService/RetrieveIdentityProviderIntent` calls
   `idp-webhook`, which completes a missing first or last name of the
   proposed user from the Entra display name. Otherwise Login V2 shows
   its registration form instead of creating the user (see Findings).
3. At the first login, Login V2 calls
   `zitadel.user.v2.UserService/CreateUser` with an IdP link (IdP ID,
   Entra `oid`, UPN).
4. An Actions v2 `restCall` request execution on that method calls
   `idp-webhook` before ZITADEL creates the user. The webhook:
   - maps the organization to its user domain;
   - finds the account by the federated account marker of
     INSTRUCTIONS.md, `employeeType` (IdP alias) and `employeeNumber`
     (Entra `oid`);
   - otherwise creates it with the `add-user` action of the account
     provider, and writes the marker with the module service account
     (`idp1-svc`, member of Domain Admins);
   - refuses an existing account without the marker of the user;
   - returns the request with the user name of the account.
5. ZITADEL creates the user, with the user domain user name. Any webhook
   error blocks the user creation (`interruptOnError`).

Only Login V2 creates users through the API: Login V1 creates them
internally, without request executions, so the account could only be
created asynchronously.

## Setup

    runagent -m idp1 zitadel-spike-setup <<'EOF'
    {"domain": "ad1.test", "entra": {"tenant_id": "...", "client_id": "...", "client_secret": "..."}}
    EOF

The Entra ID application needs the redirect URI
`https://<host>/idps/callback`. The output prints the authorization URL
of a test OIDC application of the organization.

## Findings

Verified on cluster rl1+rl2 (core 3.26.1-dev.2, Samba AD `ad1.test`):

- **Entra ID federation creates the user domain account**: a first
  browser login of an Entra ID user unknown to NS8 (UPN
  `e.u1@<tenant>.onmicrosoft.com`) created `e.u1@ad1.test` with display
  name, mail and the `entra` marker, then the ZITADEL user `e.u1` with
  its Entra link, in about 3 seconds, before the authorization code was
  issued.
- **Missing names break the automatic creation.** Graph `/me` returns
  only `displayName`, `id`, `mail` and `userPrincipalName` for a user
  without first and last name. Login V2 then shows a "Complete your
  data" form, whose save creates the user with `AddHumanUser` (user name
  = the typed email, no IdP link) and then `AddIDPLink`: the CreateUser
  execution does not run, and the save requires `allowRegister`, which
  also enables password self-registration. Saving failed with
  `register.errors.registerNotAllowed`. The Response execution on
  `RetrieveIdentityProviderIntent` avoids the form. In protojson the
  proposed user is the top-level `createUser` key (a oneof), next to the
  deprecated `addHumanUser`; Login V2 reads `createUser` first.
- The IdP has `emailVerified: true`, so the Entra `mail` is trusted
  without verification, as the email claim of Keycloak was.
- **Synchronous account creation works**, tested by calling CreateUser
  with an IdP link, as Login V2 does. The webhook created
  `john.spike@ad1.test` with `add-user` (UPN, display name, mail) and
  the marker; ZITADEL created the user `john.spike`
  (`preferredLoginName` `john.spike`, no organization suffix, thanks to
  the org domain policy `userLoginMustBeDomain: false`).
- **Linking by marker works**: with the ZITADEL user deleted, like after
  the loss of its database, and a changed UPN, the same `oid` was
  linked again to `john.spike`, without a new account.
- **Collisions are refused**: another `oid` with the same UPN was
  refused, and ZITADEL did not create the user.
- `agent.tasks.run()` works only in the main thread: the webhook serves
  one request at a time, which also prevents duplicate accounts.
- The default `HTTPClient.DenyList` of ZITADEL blocks loopback and
  private addresses: a webhook on the node needs a narrower deny list
  (`169.254.0.0/16` here), which also allows other targets on private
  networks.
- Login V2 is one more container (Next.js), and its own Traefik route.
- The issuer is one for the whole instance,
  `https://idp1.dp.nethserver.net`: `issuer_url_prefix` is not
  published.
- `add-user` sets a random password on federated accounts; Keycloak
  created them without a password.
- Resident memory after start: ZITADEL 145 MB, Login V2 173 MB,
  PostgreSQL 95 MB.

To do: the denial of password
logins to federated accounts, the `ldap_uuid` claim, the mail audience,
and native accounts through an LDAP IdP.
