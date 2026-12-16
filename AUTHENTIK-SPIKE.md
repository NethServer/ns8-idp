# Authentik spike

This branch replaces Keycloak with [Authentik](https://goauthentik.io)
2026.11.0 to evaluate it as an NS8 OIDC provider against the [single
sign-on contract](https://nethserver.github.io/ns8-core/core/user_domains/#single-sign-on),
with the same steps as the ZITADEL spike (branch `zitadel-spike`,
`ZITADEL-SPIKE.md`). It is a spike: it is not meant to be merged. The
README still describes the Keycloak module of the main branch.

Tested on rl1 (core 3.26.1-dev, 1.7 GB RAM, Rocky Linux 9) with module
`idp2` on host `idp1.dp.nethserver.net`, user domains Samba AD
`ad1.test` (samba1) and OpenLDAP `ldap2.test` (openldap1).

## Services

A Podman pod (`idp.service`) holds three containers:

| Unit | Image | Pod port | Host port |
|---|---|---|---|
| `postgres.service` | `postgres:18.6-trixie` | 5432 | none |
| `authentik-server.service` | `ghcr.io/goauthentik/server:2026.11.0` (`server`) | 9000 | `TCP_PORT`, routed by Traefik |
| `authentik-worker.service` | same image (`worker`) | 9001, metrics 9301 | none |

`idp-webhook.service` runs on the host in the module agent environment
on `TCP_PORT + 101`, reached by the pod through pasta (`-T`), as in the
ZITADEL spike. Authentik has no Redis since 2025.10: PostgreSQL also
holds the task queue and the cache.

At the first start the server applies the migrations and the bootstrap
settings: `AUTHENTIK_BOOTSTRAP_TOKEN` is an API token of `akadmin`, used
by the module scripts. The worker then applies the default blueprints
(flows, stages, mappings): the setup script must wait for them.

Problems found while deploying:

- **The worker has its own HTTP and metrics listeners** (9000 and 9300,
  like the server). In one pod they collide: the worker Python process
  exited at start, the Rust supervisor kept running and the health check
  stayed green, so no task ran and the blueprints were never applied. The
  worker unit sets `AUTHENTIK_LISTEN__HTTP`/`__METRICS` to other ports.
- **The LDAP sync deadlocks a small worker.** `ldap_sync` waits for its
  page subtasks with `group().run().wait()` in a worker thread, for up to
  `ldap.task_timeout_hours` (2 hours). With the default 2 threads and two
  LDAP sources synchronizing together, both threads wait and nothing
  else runs (blueprints included). `AUTHENTIK_WORKER__THREADS` must be
  larger than the number of LDAP sources: one per user domain.
- **Forwarded headers are not trusted.** pasta rewrites the source of
  the connections to the published loopback port to the node address,
  which is not in the default trusted proxy CIDRs: the issuer was
  `http://` and every client had the node IP (rate limits, reputation).
  The port is published only on the host loopback, so the module trusts
  every source (`AUTHENTIK_LISTEN__TRUSTED_PROXY_CIDRS=0.0.0.0/0,::/0`).
- `AUTHENTIK_WEB__BASE_URL` is required since 2026.11.
- The embedded outpost polls `/api/v3/outposts/instances/` every 5
  seconds and logs a 404 each time.
- First start (migrations and blueprints) took about 3.5 minutes.

## Design: one installation, one login flow per user domain

**Authentik 2026.11 removed multi-tenancy** (an Enterprise preview until
2026.8): there is no equivalent of the ZITADEL virtual instances or of
Keycloak realms. Users, sessions and flows are shared by the whole
installation. `authentik-spike-setup` builds the isolation of each user
domain from flows and policies:

    runagent -m idp2 authentik-spike-setup <<'EOF'
    {"domain": "ad1.test", "entra": {"tenant_id": "...", "client_id": "...", "client_secret": "..."}}
    EOF

For each user domain:

- an **LDAP source** through ldapproxy (read-only bind), with one
  property mapping that stores the user as `<user>@<domain>` (user names
  are unique in the whole installation, and `alice` exists in both test
  domains), with the attributes `ns8_domain`, `ns8_username` (plain user
  name), `ns8_ldap_uuid` (`objectGUID` uppercase without braces, or
  `entryUUID`) and `ns8_federated` (`employeeType`). Hidden users are
  skipped (`SkipObject`);
- an **authentication flow** `ns8-<domain>-authentication`, set on every
  OAuth2 provider of the domain: identification stage (the user types
  the plain user name; `pretend_user_exists` lets an unknown name
  continue), a deny stage guarded by the login policy, the password
  stage with the LDAP backend only, the login stage;
- the **login policy**: it synchronizes the typed user from LDAP with
  the internal `UserLDAPSynchronizer` of the source, picks
  `<typed>@<domain>`, refuses inactive and federated accounts, and makes
  it the pending user;
- an **access policy** bound to every application of the domain:
  `ns8_domain` must match;
- OAuth2 providers with their own issuer
  `https://<host>/application/o/<slug>/` and the `ns8 profile` scope
  mapping (`preferred_username` = plain user name, `ldap_uuid`).

`authentik-spike-login` runs the code flow of an application without a
browser, through the flow executor API, and prints the claims
(`domain`, `username`, `password`, `app_domain`, `app`, `introspect`,
`session` to reuse the cookies of the previous run);
`authentik-spike-flow` runs any flow with given stage answers.

## Native accounts and claims

| Test | Result |
|---|---|
| `alice@ad1` to the ad1 app | works: `preferred_username` `alice`, `ldap_uuid` `50AD4ACB-…` (the `objectGUID`), issuer `…/application/o/ad1-test-test/` |
| `alice@ldap2`, `bob@ldap2` to the ldap2 app | work: plain names, `ldap_uuid` = `entryUUID` |
| `bob` to the ad1 app | refused: no `bob` in ad1 |
| `bob@ldap2.test` typed in the ad1 login | refused |
| wrong password | refused by the LDAP bind |
| `ldapservice` (hidden) | refused: not synchronized |
| `dave`, created in OpenLDAP seconds before | works: the login policy synchronized it |
| `alice@ad1` disabled in AD | refused: the policy synchronized `is_active=false`; enabled again, works |
| `carol@ldap2` locked in OpenLDAP | refused by the LDAP bind (the Authentik user stays active: OpenLDAP locks are not mapped) |
| `john.ak` (federated, `employeeType=entra`) with an LDAP password set by the administrator | refused by the login policy |
| ID token, access token (JWT) and userinfo | carry `preferred_username`, `ldap_uuid`, `email`, `name` |

- **The scheduled LDAP sync runs every 2 hours** for each source. Without
  the synchronization in the login policy, a new account could not log
  in for up to 2 hours, and renames would lag behind. The policy uses
  internal classes of Authentik (`UserLDAPSynchronizer`, with a stub
  task object): an upgrade can break it.
- The LDAP password backend binds the user DN against **every** enabled
  LDAP source until one succeeds: one failed bind for each other user
  domain at each login.
- Users of the user domains exist in the Authentik database (a copy,
  like ZITADEL): deleted accounts are removed by the scheduled sync
  (`delete_not_found_objects`); until then the LDAP bind fails.

## Security findings

Both are mistakes of the module configuration, not of Authentik, but
they show how easily an Authentik flow fails open:

- **A stage whose binding policies fail is skipped, not denied.** The
  first version had the login policy on the password stage: typing the
  internal name `bob@ldap2.test` in the ad1 login matched the user
  directly, the policy refused it, the password stage was skipped and
  the login stage logged bob in **without a password**. The ad1 app
  refused the token (access policy), but the same browser session then
  got a token of the ldap2 app. Fixed by moving the policy to a deny
  stage, negated: the deny stage runs when the policy refuses or fails.
  The password stage has no policy.
- **Local passwords bypass the user domain**, as in ZITADEL: any user
  can run the default password change flow (`default-password-change`)
  and set a local Authentik password; the default authentication flow
  accepts it (and app passwords), also after the account is locked in
  LDAP. Tested: bob set a local password, was locked in OpenLDAP, logged
  in through `default-authentication-flow` and got a token of the ldap2
  app. Fixed by a deny stage in the default authentication flow with a
  negated policy that lets only users outside the user domains
  (`akadmin`) through. The per-domain flows use only the LDAP backend.

## Mail audience and introspection

The introspection endpoint answers `active: true` only for tokens of the
introspecting provider, or of a provider that lists it in
`jwt_federation_providers`. The setup creates per domain a `mail`
application (Dovecot) and a `webmail` application that lists the mail
provider.

| Token | Introspected by | Result |
|---|---|---|
| `bob@ldap2` webmail | ldap2 mail | `active: true`, `preferred_username` `bob`, `ldap_uuid` |
| `bob@ldap2` test app | ldap2 mail | `active: false` |
| `bob@ldap2` webmail | ad1 mail | `active: false` |
| `alice@ad1` webmail | ad1 mail | `active: true` |

- **The audience is decided by the provider configuration**, not by a
  scope the client requests: no equivalent of the ZITADEL hole where any
  client could take the audience of any project. `register-client` with
  `audience` maps to `jwt_federation_providers`.
- The same setting also lets the mail provider use its own JWTs
  (client credentials) to obtain tokens of the webmail provider: the
  mail module is trusted anyway.
- The token `aud` holds only the webmail client ID. The introspection
  answer has the ID token claims, `active`, `scope` and `client_id`, but
  no `username`: Dovecot needs `username_attribute = preferred_username`.
- Not tested with a real Dovecot.

## Isolation between user domains

- Plain `preferred_username` in every user domain, even with the same
  user name in two domains (`alice`): the internal user name carries the
  `@domain` suffix, the claims do not.
- Separate issuers, but per application, not per user domain: all on
  one host name, no extra DNS names or certificates (unlike ZITADEL
  virtual instances). `srv/http/oidc` cannot publish an issuer prefix
  per user domain; consumers must use the issuer returned by
  `register-client`.
- **One browser session for the whole installation.** After `alice@ad1`
  logs in, the ldap2 apps answer "Permission denied" instead of a login
  page: the user must log out first. Keycloak realms and ZITADEL
  instances keep separate sessions.
- The isolation depends on every application having the access policy
  and the domain authentication flow: a provider created without them
  admits every user of the installation.

## Entra ID federation

The Entra ID source of the domain (`entra-<domain>`, type `entraid`)
appears as a button of the domain login. Its flows:

- **enrollment** (first login): a deny stage with a negated policy that
  calls `idp-webhook` with the Entra `oid` (the connection identifier,
  Graph `id`), the UPN, display name and mail. The webhook finds the AD
  account by the marker (`employeeType=entra`, `employeeNumber=oid`) or
  creates it with `add-user` and writes the marker with the service
  account `idp2-svc` (Domain Admins). The policy then synchronizes the
  account and makes it the pending user: Authentik links the Entra user
  to the account of the user domain. Any error denies the login;
- **authentication** (later logins): the policy synchronizes the linked
  account again and refuses it when disabled.

Webhook results (called directly, fake `oid`):

| Request | Result |
|---|---|
| new `oid`, UPN `john.ak@tenant` | `john.ak@ad1.test` created with the marker |
| same `oid`, other UPN | linked to the existing `john.ak` |
| other `oid`, UPN `john.ak@other` | refused: account exists without that marker |
| other `oid`, UPN `alice@tenant` | refused |
| wrong token | refused |

**Not tested yet: the browser login with Entra ID.** Authentik sends the
fixed redirect URI `https://idp1.dp.nethserver.net/source/oauth/callback/entra-ad1-test/`,
which is not registered in the Entra test application (it has only the
ZITADEL and Keycloak URIs). Unlike ZITADEL, no ID token webhook is
needed: the source reads the profile from Graph `/me`, including users
without first and last name.

## Resources

`idp2` on rl1, one web worker (`AUTHENTIK_WEB__WORKERS=1`) and one task
process with 4 threads; measured on 2026-12-15 while the host was
swapping (other modules: samba, openldap, loki, metrics, porthos).

| | Authentik | ZITADEL (spike) | Keycloak |
|---|---|---|---|
| Images (without PostgreSQL) | **1.5 GB** | 183 + 233 MB | 484 MB |
| Database size | 34 MB | 39 MB | 36 MB |
| Restart until OIDC discovery answers | 21.5 s | 6.0 s | 19.8 s |
| Memory after start (RSS) | server 206 MB + worker 187 MB | 202 + 124 MB | 495 MB |
| Memory, server cgroup after 20 logins | 390 MB | | |
| Logins (whole code flow, see below) | 20/20, 2.26 s average, 5.1 s max | 20/20, 0.6 s | 115 ms (password grant) |

- Each Authentik login above runs the authorize redirects, the
  identification and password stages (with an LDAP sync of the user and
  a bind per LDAP source), the token exchange and userinfo, through
  Traefik, from a Python client that starts with `runagent` (about
  0.4 s).
- The default settings (2 web workers) use more memory: the gunicorn
  worker alone is about 190 MB.

## Licensing

Authentik is open core:

- the code outside `authentik/enterprise/` is MIT;
- the code under `authentik/enterprise/` is under the Enterprise Edition
  license (source available): production use needs a subscription
  counted per user, and copying or distributing it is forbidden. The
  official image contains both parts; without a license the Enterprise
  features are off.

**The spike uses no Enterprise feature.** The installation reports
`"status": "unlicensed"` (`/api/v3/enterprise/license/summary/`), and
everything configured here is MIT code: LDAP source, OAuth2 provider and
introspection (`jwt_federation_providers` included), Entra ID OAuth
source, identification, password, deny and login stages, expression
policies, scope mappings. Read-only mode applies only to an installed
license that expired or is exceeded, not to unlicensed installations.

Enterprise features close to the scope of an NS8 IdP:

| Feature | Impact |
|---|---|
| Password lockout, Account Lockdown | not needed: passwords are checked by the LDAP bind, so the user domain enforces lockout and disabled accounts |
| Required actions (e.g. forced password change), password history | the user domain enforces its password policy, but an expired LDAP password cannot be changed in the login flow without Enterprise or custom flows |
| Microsoft Entra ID provider (sync users to Entra), Source stage | not used: the Entra ID OAuth source (MIT) covers the federation |
| Enhanced audit log, CSV exports, user expiration and offboarding, access requests, devices and agent | not part of the SSO contract |

Risks:

- **Features move to Enterprise.** Multi-tenancy was an Enterprise
  preview and was removed in 2026.11 (Enterprise customers are pointed
  to multi-instance deployments); password lockout, free in Keycloak, is
  Enterprise. Features we may want later can stay or become paid.
- **Own images.** Pulling the official image is fine. A rebuilt or
  patched image must leave out `authentik/enterprise/`, otherwise
  NethServer would distribute EE code.
- **Admin UI.** It offers the Enterprise features: an administrator who
  enables one in production needs a subscription. The module should keep
  administrators away from the Authentik admin interface anyway.
- **Support.** Paid support exists only from Authentik Security;
  Nethesis would support the open source part alone.

For comparison: Keycloak (Apache 2.0) and LemonLDAP::NG (GPL) have no
paid feature tier.

## Summary

| Step | Result |
|---|---|
| 1. Entra ID federation creates the account in the user domain | built (source, enrollment policy, webhook); webhook verified; browser login blocked on the Entra redirect URI |
| 2. `ldap_uuid` and `preferred_username`, native LDAP logins | works, with a login policy that also synchronizes the user from LDAP |
| 3. Mail audience and introspection | works, decided by the provider configuration |
| 4. Isolation between user domains | works with per-domain flows and access policies; one session for all domains |
| 5. Resources | about the memory of ZITADEL with 1 web worker, Keycloak-like restart, 1.5 GB image |
| 6. Multi-tenancy | removed in 2026.11: no per-domain instances |

Authentik fits the contract with configuration and Python expression
policies only: no patched images and no extra login UI (ZITADEL needed
both). The LDAP source is still a copy of the user domain, synchronized
every 2 hours, which the login policy refreshes through internal APIs.
Every isolation rule is a policy that the module must set on every
flow and application, and a mistake fails open.
