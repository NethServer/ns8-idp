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

## Native accounts and claims

Native accounts of the user domain log in through an LDAP IdP of the
organization: ZITADEL binds as the user to ldapproxy, at
`ldap://cluster-localnode:<port>`, and creates the ZITADEL user at the
first login. The IdP binds with the read-only ldapproxy credentials and
maps `sAMAccountName` (user name), `objectGUID` (ID), `displayName`,
`givenName`, `sn` and `mail`. The webhook handles its users at
CreateUser: it never creates accounts, it sets the user name, and it
refuses hidden users and federated accounts.

The `ldap_uuid` claim comes from a function execution on `preuserinfo`
and `preaccesstoken`: the webhook reads the `objectGUID` of the account
(`entryUUID` for OpenLDAP) through ldapproxy and appends it, uppercase
for AD. ZITADEL cannot map an LDAP attribute to a claim by
configuration.

`zitadel-spike-login` runs the code flow of the test application for a
native account without a browser (IdP intent, CreateUser, session, auth
request callback with the login-client PAT, code exchange), and prints
the token claims:

    runagent -m idp1 zitadel-spike-login <<'EOF'
    {"domain": "ad1.test", "username": "alice", "password": "..."}
    EOF

Results:

- **Claims match the user domain**: for `alice`, the ID token,
  userinfo and the JWT access token carry `ldap_uuid`
  `BE714432-2F71-4520-9602-66AB9F99AC1D`, the AD `objectGUID` in
  uppercase as Nextcloud expects; `preferred_username` is `alice`.
- Native AD accounts have no `givenName` and `sn` either: the intent
  execution completes their names, otherwise Login V2 shows its
  registration form to them too.
- **Password policy applies**: a wrong password and a locked account
  fail the LDAP bind, and so the login.
- **Hidden users are refused only by the webhook**: the LDAP IdP has no
  filter for them, and `ldapservice` (the ldapproxy bind account) bound
  successfully; the webhook refused its user creation.
- **Federated accounts cannot log in with an LDAP password**: with a
  password set by the administrator, `e.u1` passed the LDAP bind, and
  the webhook refused the user creation because of the `entra` marker.
  This is the equivalent of the Keycloak password denial, at the first
  LDAP login only.
- ZITADEL encodes a binary LDAP ID attribute (`objectGUID`) in base64,
  but returns it as is when the bytes happen to be valid UTF-8: the link
  ID is stable, but its format is not uniform.
- Each token costs LDAP lookups: one for `preaccesstoken`, one for each
  `preuserinfo` (ID token and userinfo).
- The token audience holds the client ID and the project ID.
- Finalizing an auth request with a session needs the login-client
  role: the IAM_OWNER machine user gets "No matching permissions".

## Mail audience and introspection

The contract lets a webmail client add the mail module client to its
token audience (`register-client` `audience`), because the mail server
(Dovecot) introspects tokens and accepts only those that list it.

In ZITADEL, introspection answers `active: true` only when the token
`aud` contains the client ID or the **project ID** of the introspecting
client (`validateIntrospectionAudience`). The audience comes from the
auth request: an action cannot change `aud` (`append_claims` skips
existing claims). A token gets the audience of another project in two
ways only:

- the client requests the scope
  `urn:zitadel:iam:org:project:id:<project>:aud`;
- the client is an app of the same project.

Test, with `zitadel-spike-login` (`"introspect": true`), as `alice`: an
API app `mail-introspection` in the project `ns8-mail` stands for
Dovecot, and introspects the access token.

| Case | Token `aud` | Introspection |
|---|---|---|
| test app (project `ns8-spike`, JWT) | client, `ns8-spike` | `active: false` |
| test app + mail project `aud` scope | + `ns8-mail` | `active: true` |
| `webmail` app inside `ns8-mail` (opaque token) | client, `ns8-mail` | `active: true` |
| test app + mail scope, with the audience check | | login refused |
| same, audience registered for the client | + `ns8-mail` | `active: true` |

- **Any client can take the audience of any project**, just by asking
  for its scope: the audience is decided by the client, not by the
  provider as with `register-client`. A Request execution on
  `zitadel.oidc.v2.OIDCService/CreateCallback`, which completes every
  Login V2 login, closes it: the webhook reads the auth request with the
  login-client PAT and refuses project audiences not registered for the
  client (`audiences` in `state/zitadel.json`).
- **The consumer must request the audience scope**, or the provider must
  put the client in the project of the mail module. The scope works for
  several audiences, but the client must know the project ID:
  `register-client` would have to return the scopes to request. The
  same project needs no client change, but a client can be in one
  project only.
- When active, the introspection has `username` and
  `preferred_username` (the user domain user name, as Dovecot needs) and
  `ldap_uuid`. Opaque and JWT access tokens behave the same.
- **Every introspection runs `preuserinfo`**, so one more webhook call
  and LDAP lookup for each IMAP or SMTP authentication that Dovecot does
  not cache.
- Not tested with a real Dovecot: the mail module with OIDC is on its
  `feat-8080` branch.

## Isolation between user domains

A second user domain, OpenLDAP `ldap2.test` with `alice` (same name as
`alice@ad1.test`) and `bob`, has its own organization, LDAP IdP
(`uid`, `entryUUID`, `displayName`, `mail`) and projects. ZITADEL has
one issuer for every organization, so the isolation that Keycloak gets
from one realm per user domain must come from ZITADEL settings.
`zitadel-spike-login` takes `app_domain` (the organization of the
application) and `no_org_scope`.

| Test | Result |
|---|---|
| `bob@ldap2` to the ldap2 app | works, `ldap_uuid` is the `entryUUID` (OpenLDAP works) |
| `bob@ldap2` to the ad1 app, with the ad1 org scope | refused: "User is no member of the required organization" |
| `bob@ldap2` to the ad1 app, **without** org scope | **token issued**: `preferred_username` `bob` for an ad1 app |
| same, with the project check on the ad1 project | refused: `Errors.User.ProjectRequired` |
| `alice@ad1` to the ldap2 app, project check | refused |
| `alice@ad1` to the ad1 app, project check | works |
| `alice@ldap2`, first login, plain login names | refused: "User already exists" |
| `alice@ldap2`, login names suffixed in ldap2 | works, `preferred_username` `alice@ldap2.test` |

- **Without the project check, any user of the instance can log in to
  any application.** The organization scope restricts the login, but
  the client chooses whether to send it. The provider must enable the
  project check (`hasProjectCheck`, "check for project on
  authentication") on every project it creates: `zitadel-spike-setup`
  does it now. Otherwise an application that matches users by name
  would log in `bob@ldap2` as the `bob` of its own domain.
- **Plain login names collide across user domains.** With
  `userLoginMustBeDomain: false`, needed for a plain
  `preferred_username`, user names are unique in the whole instance:
  the second `alice` cannot be created. With suffixed login names (the
  organization primary domain set to the user domain name), user names
  are unique per organization, but `preferred_username` becomes
  `user@domain`, and `append_claims` cannot replace it. That breaks the
  contract rule "`preferred_username` is the user name in the user
  domain": Dovecot can strip the domain (`%n`), but Roundcube appends
  the mail domain to it. Plain names fit a single user domain only.
- The webhook strips `@<domain>` from `preferred_username` before the
  LDAP lookup of `ldap_uuid`.
- Right after CreateUser, the session API answered "User could not be
  found" once: the projections of ZITADEL lag behind the write.
- Not tested: one ZITADEL virtual instance per user domain, which would
  give each user domain its own issuer, host name and user name space.
- NS8 OpenLDAP `add-user` stores `cn` and `sn` with a trailing newline
  (`cn: Alice\n`, `sn: " Ldap2\n"`), unrelated to this spike.

## Resource usage compared with Keycloak

ZITADEL `idp1` on rl1, and the Keycloak module from `main` as `idp2`
on rl2, with realms for `ad1.test` and `ldap2.test`. Both hosts have
1.7 GB of RAM, PostgreSQL 18.6 and no memory limits. Measured on
2026-12-10.

| | ZITADEL (idp1) | Keycloak (idp2) |
|---|---|---|
| Images (without PostgreSQL, 464 MB) | 183 + 233 MB (API + Login V2) | 484 MB |
| Database size | 39 MB | 36 MB |
| Restart until OIDC discovery answers | 6.0 s (login UI 8.3 s) | 19.8 s |
| Memory, main processes, after the logins | ZITADEL 202 MB, Login V2 124 MB, webhook 27 MB | Java 495 MB |
| Memory, container cgroups, after the logins | 127 + 91 + 87 (PostgreSQL) MB | 495 + 69 (PostgreSQL) MB |
| Logins | 20/20, about 600 ms each | 50/50, 115 ms each |

- The logins are not the same flow. Keycloak: one password grant of
  the realm `admin-cli` client, with the LDAP bind. ZITADEL has no
  password grant: `zitadel-spike-login` runs the whole flow (authorize,
  LDAP intent, session, callback, token exchange, userinfo, with the
  claims webhook and its LDAP lookups). Its 1033 ms per run include
  438 ms of `runagent` and Python startup.
- The Keycloak JVM has no heap limit: its default heap can grow to a
  large share of the host memory under load. ZITADEL memory is lower
  and depends less on the load, but Login V2 (Next.js) grows when the
  browser pages are used (173 MB seen after the browser tests).
- The spike started `idp1` from the Keycloak module image, so its
  storage also holds the unused `idp-keycloak` image (484 MB).
- Overall: ZITADEL needs roughly half the memory of Keycloak and
  starts three times faster, with images of a similar size.

## One virtual instance per user domain

One ZITADEL process and database can serve many virtual instances,
each with its own host name, issuer, users, organizations, IdPs,
projects and Actions v2 targets. `ldap2.test` moved from an
organization of the default instance to its own instance, on host
`ejabberd1.dp.nethserver.net`; `ad1.test` stays in the default instance
on `idp1.dp.nethserver.net`.

How the spike does it:

- `create-module/15systemuser` generates the key pair of a system API
  user (`ns8-system`, roles `SYSTEM_OWNER` and `IAM_LOGIN_CLIENT`).
  ZITADEL gets the public key in `ZITADEL_SYSTEMAPIUSERS`; the module
  signs short-lived JWTs with the private key (audience: the external
  URL of the default instance).
- `zitadel-spike-setup` with `instance_host` creates the instance with
  `POST /system/v1/instances/_create` (first organization named after
  the user domain, a machine IAM owner whose PAT is returned and kept in
  `instance-<domain>.pat`), sets the Login V2 base URI of the instance
  to its own host, adds the Traefik routes of the host, then configures
  the instance like the default one: LDAP IdP, the four webhook
  targets and executions, the test and mail projects.
- Login V2 runs in system user mode (`SYSTEM_USER_ID`,
  `SYSTEM_USER_PRIVATE_KEY`, `AUDIENCE`) instead of the login-client
  PAT, and without the forced `Host` header: one container serves every
  instance, selected by the host of the browser request
  (`x-zitadel-instance-host`).
- The webhook tries the signing keys of each instance for the path:
  the matching key tells the instance. Organization, IdP and client IDs
  are unique across instances, so the organization to user domain map
  is unchanged.

| Test | Result |
|---|---|
| `alice@ldap2` to the ldap2 app | works: issuer `https://ejabberd1.dp.nethserver.net`, `preferred_username` **`alice`** |
| `bob@ldap2` to the ldap2 webmail, introspection by the ldap2 mail client | `active: true`, `username` `bob`, `ldap_uuid` |
| `alice@ad1` to the ad1 app | works: issuer `https://idp1.dp.nethserver.net`, `preferred_username` `alice` |
| `bob@ldap2` to the ad1 app, no org scope | refused: the ldap2 IdP does not exist in the default instance |
| `alice@ad1` to the ldap2 app, no org scope | refused, the same way |
| ldap2 token introspected by the ad1 mail client | `active: false` |
| ad1 token introspected by the ldap2 mail client | `active: false` |
| authorize on the ldap2 host | redirects to `https://ejabberd1.dp.nethserver.net/ui/v2/login/...` |
| discovery and login page through Traefik, both hosts | 200; Let's Encrypt certificate for the new host |

- **Plain user names in every user domain**: login names are unique
  per instance, so `preferred_username` keeps the user name of the
  user domain, as the contract says. No `@domain` suffix, no extra
  claim.
- **Isolation by construction**: users, IdPs, clients and tokens of a
  user domain do not exist for the other instances. The project check
  is no longer what keeps user domains apart.
- **One host name per user domain**: ZITADEL selects the instance by
  host, and its endpoints are at the root of the host, so a path prefix
  like `/realms/<domain>` of Keycloak is not possible. Each user domain
  needs a DNS name and a certificate (a wildcard name would help), and
  `srv/http/oidc` must publish more than one host, or the issuer of
  each user domain, as `register-client` already returns it.
- Cost: ZITADEL 193 MB and Login V2 131 MB after the instance and its
  logins, no measurable growth.
- Right after the instance creation, the first call with its PAT got
  "No matching permissions found"; a retry worked. The module must wait
  for the new instance to be ready.
- Each instance also gets a generated domain,
  `<name>-<random>.<ExternalDomain>`.
- At startup, Login V2 logs "Instance not found" for `localhost:8080`:
  its self check has no instance host. Harmless.
- Not tested: a browser login on the new host (the routes are ready),
  Entra ID in a virtual instance (redirect URI
  `https://<instance host>/idps/callback`), instance removal with the
  user domain.

## Browser logins in virtual instances

Cluster rebuilt on 2026-12-14 from the resume recipe. `ldap2.test` has
its instance on `ejabberd1.dp.nethserver.net`, `ad1.test` (with Entra
ID) on `webtop1.dp.nethserver.net`; the default instance on
`idp1.dp.nethserver.net` holds no user domain.

| Test | Result |
|---|---|
| Entra ID first login on `webtop1` | AD account `e.u1` created with the `entra` marker; ID token and userinfo: issuer `webtop1`, `preferred_username` `e.u1`, `ldap_uuid` equal to its `objectGUID` |
| `alice@ldap2` with the "ldap2.test accounts" button | works |
| `alice@ad1` and `carol@ldap2` (first login) typing the user name | work, with the patched Login V2 image only (see below) |

Problems found and fixed:

- **Instance host of Login V2 requests.** Login V2 sends the `Host`
  header as `x-zitadel-instance-host`, and some of its internal requests
  carry the container address (`idp:3000`): the instance was not found
  (React error #441 in the browser). Other requests send only the
  instance host. ZITADEL now tries the public host first, then the
  instance host: `ZITADEL_INSTANCEHOSTHEADERS=x-zitadel-public-host,x-zitadel-instance-host`.
- **Login V2 and LDAP users.** Typing a user name linked to an LDAP IdP
  fails with "Unknown identity provider type"
  ([zitadel#12210](https://github.com/zitadel/zitadel/issues/12210),
  open since 2026-05, unfixed in v4.22.0; PR
  [zitadel#12217](https://github.com/zitadel/zitadel/pull/12217) is
  unreviewed and does not cover the login name step). With the missing
  type mapping only, the login name step starts an external IdP flow,
  which LDAP does not have, and ends on `/idps/callback...` (404).
  `zitadel-login/` builds a Login V2 image whose `patch-ldap.js` adds the
  mapping and redirects LDAP users to the LDAP form, like the IdP
  buttons do. It patches compiled code: **for the spike only**, not for
  production.
- **Local passwords bypass the user domain.** Every user can open the
  console self-service page (`/ui/console/users/me`) and set a local
  ZITADEL password ([zitadel#10312](https://github.com/zitadel/zitadel/issues/10312)).
  With the default login policy, ZITADEL then accepts it: a session was
  created for `carol` with her local password while her account was
  locked in OpenLDAP. With `allowUsernamePassword: false` in the login
  policy of the organization, the session API refuses it ("Login with
  Username / Password is not allowed"), and LDAP and Entra ID logins
  still work. The setup now sets it, and updates existing policies.
- The console still lets users edit their ZITADEL profile (name, mail):
  those changes reach the tokens until the next login, when the LDAP
  IdP updates the user again. A production module should keep the
  console away from the instance hosts of the user domains.
- Right after a user is created, the session API may answer "User could
  not be found" for a second: `zitadel-spike-login` retries.

## Summary

| Step | Result |
|---|---|
| 1. Entra ID federation creates the account in the user domain | works, through an execution on CreateUser and a webhook that writes to AD |
| 2. `ldap_uuid` and `preferred_username`, native LDAP logins | works, through the LDAP IdP and a claims webhook with an LDAP lookup per token and userinfo |
| 3. Mail audience and introspection | works, but restricting audiences needs a CreateCallback webhook |
| 4. Isolation between user domains | needs the project check on every project; user names collide across domains, or `preferred_username` gets a `@domain` suffix |
| 5. Resources | about half the memory of Keycloak, faster start |
| 6. One virtual instance per user domain | works: plain user names, separate issuers, isolation by construction; one host name per user domain |
| 7. Browser logins and Entra ID in virtual instances | work; typed LDAP user names need a Login V2 patch; local passwords must be disabled |

ZITADEL fits the NS8 contract only with a webhook service of the
module on the login path (user creation, names, claims, audiences).
With one virtual instance per user domain, the single issuer and the
instance-wide user names are no longer a problem: the price is a host
name for each user domain.

To do: instance removal with the user domain, an LDAP sync job
(deleted, disabled and renamed accounts), keeping the console away from
the user domain hosts.
