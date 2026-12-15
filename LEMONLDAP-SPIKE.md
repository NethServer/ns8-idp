# LemonLDAP::NG spike

This branch evaluates [LemonLDAP::NG](https://lemonldap-ng.org) (LL::NG)
as the NS8 OIDC provider, against the same requirements as the Keycloak
module of the main branch and the `zitadel-spike` branch. It is a spike:
it is not meant to be merged.

LL::NG reads users from the LDAP directory at each login, like Keycloak
LDAP federation and unlike ZITADEL, which keeps its own copy of the
users.

## Test setup

- Node `rl2.dp.nethserver.net` (cluster0), NS8 single node, 1.7 GB RAM.
- User domain `ad.dp.nethserver.net`, Samba AD module `samba1`, LDAPS on
  `10.110.128.2:636`.
- LL::NG 2.23.4, official image `docker.io/lemonldapng/lemonldap-ng`
  (Debian, nginx and the LL::NG FastCGI server in one container), GPL-2.0.
- Portal and OIDC issuer: `https://idp2.dp.nethserver.net`. Manager:
  `https://piler2.dp.nethserver.net`, allowed only to the AD
  `administrator`.

The container is a root Podman container, not an NS8 module:

```sh
mkdir -p /root/llng            # copy llng/perl and llng/run-container.sh here
bash /root/llng/run-container.sh idp2.dp.nethserver.net piler2.dp.nethserver.net
```

`run-container.sh` keeps configuration (`llng-etc`, `llng-conf`) and
sessions in named volumes and adds the Traefik routes. The helpers in
`llng/bin` run on the node, as root:

| Helper | Purpose |
|---|---|
| `llng-merge < fragment.json` | merge a JSON fragment into the configuration, without echoing values, then refresh the configuration cache |
| `llng-dump KEY...` | print configuration keys of the latest configuration |
| `llng-token USER PASSWORD [CLIENT]` | password grant, then print the decoded ID and access tokens, userinfo and introspection |
| `llng-login USER PASSWORD` | portal form login, AD choice (run from any host) |
| `llng-fedlogin EMAIL` | federated login through the Dex stand-in of Entra ID, then an authorization code flow for the `test` client |
| `llng-mailtest USER PASSWORD` | tokens of `roundcube` and `nextcloud`, introspected as `dovecot` |
| `mock-entra-setup PORTAL_HOST` | run Dex on the Podman bridge (`10.88.0.1:5556`), with test users that look like Entra users |
| `federation-setup` | Choice between AD passwords and the external provider, AD user database for both, federation plugin |
| `mail-setup` | `roundcube`, `nextcloud` and `dovecot` clients |

## Configuration steps

1. Start from the image defaults, then switch authentication from the
   `Demo` backend to AD: `authentication AD`, `userDB Same`,
   `passwordDB AD`, LDAPS server, base DN and the `ldapservice` bind
   account of the user domain (from `cluster/list-user-domains`).
2. Set `portal https://<host>/`, `https 1`, `securedCookie 1`.
3. Replace the manager rules (demo group `timelords`) with
   `$uid eq "administrator"`, disable `checkUser`.
4. Enable the OIDC issuer: `issuerDBOpenIDConnectActivation 1`, issuer
   URL, an RSA signing key pair.
5. Register a client as one JSON fragment (`oidcRPMetaDataOptions/<id>`).
6. Claims: `ldapRaw objectGUID`, macro `ldap_uuid`
   (`guid2str($objectGUID || $entryUUID)`), macro `username`
   (`lc($uid)`), client option `UserIDAttr ldap_uuid`, exported claims
   `preferred_username => username`, `ldap_uuid => ldap_uuid`, extra
   claim `ldap_uuid` in scope `profile`, and `IDTokenForceClaims`.

`guid2str` comes from `llng/perl/NS8/LLNG/Functions.pm`, bind-mounted
in the container and loaded by
`require = /usr/share/perl5/NS8/LLNG/Functions.pm` in the `[all]`
section of `lemonldap-ng.ini`.

7. Federation (`federation-setup`): `authentication Choice`,
   `authChoiceModules` `1_ad` = `AD;AD;AD` and `2_entra` =
   `OpenIDConnect;AD;Null`, `authChoiceAuthBasic 1_ad` (password grant),
   the external provider `entra` (metadata, JWKS, client, `UserAttribute`
   = immutable id claim), `customPlugins` and their
   `customPluginsParams`, and AD filters that skip disabled accounts.
8. Mail (`mail-setup`): clients `roundcube` (additional audience
   `dovecot`), `nextcloud`, `dovecot` (`UserIDAttr username`).

## Plugins

`llng/perl/NS8/LLNG/Federation.pm` (federated accounts):

1. The `oidcGotIDToken` hook keeps the claims of the external ID token.
   It runs before LL::NG validates the token (issuer, audience, expiry,
   nonce), so it changes nothing.
2. An `aroundSub` on `getUser` runs after the validation: it searches the
   AD account by the federated account marker of INSTRUCTIONS.md,
   `employeeType` (provider configuration key) and `employeeNumber`
   (immutable id claim, Entra `oid`). Without one, it creates the account
   over LDAPS with a writer account: `sAMAccountName` from the UPN local
   part, names from the claims, random password, marker. An existing
   account with that name and without the marker is never taken over.
3. The login goes on with the `sAMAccountName`: the AD user database
   loads the account, and applications get the same claims as for native
   accounts.

`llng/perl/NS8/LLNG/Introspection.pm` (mail): the
`oidcGenerateIntrospectionResponse` hook answers `active: false` when
the introspecting client is not in the audience of the token, and adds
`preferred_username`.

## Results

### Step 1: AD login and OIDC claims (PASSED, 2026-12-15)

- Portal login with AD accounts works; demo accounts are refused once
  the AD backend is set.
- Password grant for `Administrator`: RS256 ID token and JWT access
  token. The ID token and userinfo carry `preferred_username`
  `administrator` and `ldap_uuid` `C3547E67-D909-4A8F-8BF0-41E7D12C8122`,
  the Samba `objectGUID` in uppercase, as Nextcloud expects. `sub` is
  the same value.
- Introspection by an authenticated client answers `active: true` with
  `aud`, `client_id`, `scope` and `sub`.

### Step 2: federated account created in AD at the first login (PASSED, 2026-12-15)

Stand-in for Entra ID: Dex 2.46.1 with static users (`sub` as immutable
id, `email` as UPN). The real Entra ID test is still to do.

- First login of `llng.eu2@contoso.example`: the plugin created
  `CN=llng.eu2,CN=Users,...` with `employeeType` `entra`,
  `employeeNumber` (the Dex `sub`), `givenName` `Erin`, `sn` `Two`,
  enabled. Synchronous: the same request continued with the AD account.
- The `test` client got `preferred_username` `llng.eu2` and `ldap_uuid`
  `5B958812-6C40-4E67-BF22-415BA8132548`, the `objectGUID` of the new
  account.
- Second login: same account, no new one.
- `llng.alice@contoso.example` with a native `llng.alice` account and no
  marker: refused ("exists without the marker"), the native account is
  unchanged.
- Federated account disabled in AD: login refused by the AD filter.
- AD password logins keep working beside the provider choice.

### Step 3: mail tokens and introspection (PASSED, 2026-12-15)

Protocol level, no real Dovecot.

- `roundcube` token: `aud` `["roundcube","dovecot"]`; introspected by
  `dovecot`: `active: true`, `preferred_username` `llng.alice`, `sub`
  `llng.alice` (the introspection `sub` follows the `UserIDAttr` of the
  calling client).
- `nextcloud` token: `aud` `["nextcloud"]`; introspected by `dovecot`:
  `active: false` (plugin).
- Without the plugin, any authenticated client can introspect any token
  and gets `active: true`; the answer carries `aud`.

### Step 4: resources (2026-12-15)

| | LL::NG, 2 workers | LL::NG, 7 workers (default) |
|---|---|---|
| Container memory | 154 MB | 384-452 MB |
| Restart to ready | 1.2 s | |

20 sequential password grants (AD bind and search each) take 3.2 s, 20
parallel ones 1.2 s. No database: configuration and sessions are files.
For comparison (zitadel-spike): ZITADEL 202 MB + Login V2 124 MB plus
PostgreSQL, restart 6 s; Keycloak 495 MB, restart 20 s.

## Findings

- **The image starts with the `Demo` backend**: until it is changed, the
  portal and the manager accept the well-known demo accounts (`dwho` is a
  manager administrator). A module must configure the backend before
  the routes exist.
- **The default `sub` is the login name as typed** (`_whatToTrace` is
  `lc($_user)`): with a client `UserIDAttr` it is a stable LDAP value.
- **The Safe jail blocks `unpack`**: a macro cannot decode the binary
  `objectGUID`. A custom function module, loaded by `require` in
  `lemonldap-ng.ini` (not in the shared configuration, where `require`
  has no effect), does it.
- **The session stores `objectGUID` mangled** (UTF-8 decoding of the
  bytes, 15 characters): only macros computed at login see the raw
  value.
- **Configuration changes reach the portal through a local cache**
  (`Cache::FileCache`, 10 minutes, kept across container restarts): run
  `lemonldap-ng-cli update-cache` after each change.
- **`lemonldap-ng-cli` validates each change alone**: a new client cannot
  be built key by key (it is rejected for a missing redirect URI or
  client ID); merge a JSON fragment instead. `set` echoes values, private
  keys included.
- **Memory**: 384 MB with the default 7 FastCGI workers, 154 MB with
  `NPROC=2`.
- **`require` in `lemonldap-ng.ini` must be a file path**: the
  configuration loader runs `require` on a string, so a module name
  fails there (the jail accepts both).
- **Choice needs `authChoiceAuthBasic`** for the password grant (and
  HTTP basic logins), otherwise `invalid_grant`.
- **Federation plugin parameters live in the shared configuration**
  (`customPluginsParams`), writer password included: readable by
  manager administrators.
- **The `oidcGotIDToken` hook runs before the ID token validation**:
  provisioning there would act on unvalidated tokens.
- Let's Encrypt certificates of the test cluster come from the staging
  CA: test clients skip TLS verification.

## To do

- Real Entra ID tenant (`oid` and UPN claims) instead of the Dex stand-in.
- Isolation of several user domains: one LL::NG instance per user domain
  (one issuer per configuration), or Choice with per-client rules.
- Writer account with rights on one OU only, instead of Domain Admins;
  or account creation through the NS8 `add-user` action.
- OpenLDAP user domain (`entryUUID`, `uid`).
- Nextcloud and Roundcube browser logins, real Dovecot.
