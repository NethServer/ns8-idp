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
| `llng-login USER PASSWORD` | portal form login (run from any host) |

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
in the container and loaded by `require = NS8::LLNG::Functions` in the
`[all]` section of `lemonldap-ng.ini`.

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
- **Memory**: 384 MB for the container with the default 7 FastCGI
  workers (about 70 MB each); to be measured with fewer workers.
- Let's Encrypt certificates of the test cluster come from the staging
  CA: test clients skip TLS verification.

## To do

- JIT provisioning: create the AD account at the first external (Entra
  ID) login, with a custom plugin (`getUser` around-sub and
  `oidcGotIDToken` hook), and the federated account marker
  (`employeeType`, `employeeNumber`).
- Refuse disabled AD accounts when there is no AD bind (external login):
  `userAccountControl` in `AuthLDAPFilter`.
- Mail: introspection answer for Dovecot (`username` attribute,
  audience check), access rule per client.
- Isolation of several user domains: one LL::NG instance per user domain
  (one issuer per configuration), or Choice/Combination with per-client
  rules.
- Memory with fewer FastCGI workers; Nextcloud browser login.
