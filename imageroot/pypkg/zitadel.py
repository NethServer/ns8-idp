#
# Copyright (C) 2026 Nethesis S.r.l.
# SPDX-License-Identifier: GPL-3.0-or-later
#

"""ZITADEL spike helpers: API client, module secrets and the service
account of the user domain."""

import json
import os
import secrets
import subprocess
import sys
import urllib.error
import urllib.request

import agent
import cluster.userdomains

SECRETS_FILE = "zitadel.json"
ADMIN_PAT_FILE = "admin.pat"


class ApiError(Exception):
    def __init__(self, status, body):
        super().__init__(f"HTTP {status}: {body}")
        self.status = status
        self.body = body


def admin_pat(name=ADMIN_PAT_FILE):
    """Return the PAT of the IAM_OWNER machine user, or of another
    machine user of the bootstrap volume, like login-client.pat. At the
    first call it is copied from the volume, written by ZITADEL as
    another user of the user namespace."""
    if not os.path.exists(name):
        mountpoint = subprocess.run(["podman", "volume", "inspect", "bootstrap", "--format", "{{.Mountpoint}}"],
            check=True, capture_output=True, text=True).stdout.strip()
        pat = subprocess.run(["podman", "unshare", "cat", f"{mountpoint}/{name}"],
            check=True, capture_output=True, text=True).stdout.strip()
        old_umask = os.umask(0o077)
        try:
            with agent.safe_open(name) as fp:
                fp.write(pat)
        finally:
            os.umask(old_umask)
    with open(name) as fp:
        return fp.read().strip()


SYSTEM_USER = "ns8-system"
SYSTEM_KEY_FILE = "systemuser.key"

# The instance that api() calls: None is the first (default) instance,
# on IDP_HOSTNAME; otherwise the user domain of a virtual instance.
_instance = None


def system_token(lifetime=300):
    """Return a JWT of the system API user, signed with its private key
    (RS256). The audience is the external URL of ZITADEL."""
    import base64
    import time
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    def b64(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    now = int(time.time())
    header = b64(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
    payload = b64(json.dumps({"iss": SYSTEM_USER, "sub": SYSTEM_USER, "aud": f"https://{os.environ['IDP_HOSTNAME']}",
        "iat": now, "exp": now + lifetime}).encode())
    with open(SYSTEM_KEY_FILE, "rb") as fp:
        key = serialization.load_pem_private_key(fp.read(), password=None)
    signature = key.sign(f"{header}.{payload}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{header}.{payload}.{b64(signature)}"


def use_instance(domain):
    """Direct api() to the virtual instance of the user domain, or to the
    default instance if the domain has none."""
    global _instance
    _instance = domain if domain in load_secrets().get("instances", {}) else None


def instance_host(domain=None):
    """Return the host name, and OIDC issuer host, of the instance of the
    user domain (default: the current instance)."""
    domain = _instance if domain is None else domain
    instance = load_secrets().get("instances", {}).get(domain)
    return instance["host"] if instance else os.environ["IDP_HOSTNAME"]


def create_instance(domain, host):
    """Create the virtual instance of the user domain with the system API.
    Its first organization is named after the domain, and its IAM owner
    is a machine user whose PAT is stored in instance-<domain>.pat."""
    instances = load_secrets().get("instances", {})
    if domain in instances:
        return instances[domain]["id"]
    resp = api("POST", "/system/v1/instances/_create", {
        "instanceName": domain,
        "firstOrgName": domain,
        "customDomain": host,
        "defaultLanguage": "en",
        "machine": {
            "userName": "ns8-agent",
            "name": "NS8 agent",
            "personalAccessToken": {"expirationDate": "2099-01-01T00:00:00Z"},
        },
    }, token=system_token(), host=os.environ["IDP_HOSTNAME"])
    old_umask = os.umask(0o077)
    try:
        with agent.safe_open(f"instance-{domain}.pat") as fp:
            fp.write(resp["pat"])
    finally:
        os.umask(old_umask)
    data = load_secrets()
    data.setdefault("instances", {})[domain] = {"id": resp["instanceId"], "host": host}
    save_secrets(data)
    # The permissions of the new IAM owner reach the projections a few
    # seconds later: until then its calls get "No matching permissions"
    import time
    for _ in range(30):
        try:
            api("GET", "/admin/v1/policies/login", token=admin_pat(f"instance-{domain}.pat"), host=host)
            break
        except ApiError as ex:
            if ex.status not in (401, 403, 404):
                raise
            time.sleep(1)
    else:
        raise RuntimeError(f"instance {resp['instanceId']} of {domain} is not ready")
    return resp["instanceId"]


def webhook_settings(domain=None, data=None):
    """Return the Actions v2 targets of the instance of the user domain."""
    data = load_secrets() if data is None else data
    domain = _instance if domain is None else domain
    if domain in data.get("instances", {}):
        return data["instances"][domain].setdefault("webhook", {})
    return data.setdefault("webhook", {})


def api(method, path, body=None, org_id=None, pat=ADMIN_PAT_FILE, token=None, host=None):
    """Call the ZITADEL REST API on the pod port, with the host name of
    the current instance. In a virtual instance the IAM owner is the
    machine user created with the instance, and the login client is the
    system user."""
    if token is None:
        if _instance is None:
            token = admin_pat(pat)
        elif pat == ADMIN_PAT_FILE:
            token = admin_pat(f"instance-{_instance}.pat")
        else:
            token = system_token()
    url = f"http://127.0.0.1:{os.environ['TCP_PORT']}{path}"
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Host", host or instance_host())
    req.add_header("X-Forwarded-Proto", "https")
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json")
    if org_id:
        req.add_header("x-zitadel-orgid", org_id)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            payload = resp.read()
    except urllib.error.HTTPError as ex:
        raise ApiError(ex.code, ex.read().decode(errors="replace")) from None
    return json.loads(payload) if payload else {}


def load_secrets():
    try:
        with open(SECRETS_FILE) as fp:
            return json.load(fp)
    except FileNotFoundError:
        return {}


def save_secrets(data):
    old_umask = os.umask(0o077)
    try:
        with agent.safe_open(SECRETS_FILE) as fp:
            json.dump(data, fp, indent=1)
    finally:
        os.umask(old_umask)


def domain_provider(domain):
    """Return the module ID of the account provider of a user domain."""
    rdb = agent.redis_connect(use_replica=True)
    providers = cluster.userdomains.list_domains(rdb)[domain]["providers"]
    return providers[0]["id"]


def ensure_service_account(domain):
    """Create the service account of the module in the user domain, as a
    member of Domain Admins, so the webhook can write the federated
    account marker. Return it."""
    data = load_secrets()
    account = data.get("domains", {}).get(domain, {}).get("service_account")
    if account:
        return account
    user = f"{os.environ['MODULE_ID']}-svc"[:20]
    password = secrets.token_urlsafe(24) + "aA1!"
    request = {
        "user": user,
        "display_name": f"IdP service account of {os.environ['MODULE_ID']}",
        "password": password,
        "locked": False,
        "groups": ["Domain Admins"],
        "no_password_expiration": True,
        "must_change_password": False,
    }
    provider_id = domain_provider(domain)
    response = agent.tasks.run(agent_id=f"module/{provider_id}", action="add-user", data=request,
        extra={"isNotificationHidden": True})
    if response["exit_code"] != 0:
        response = agent.tasks.run(agent_id=f"module/{provider_id}", action="alter-user", data=request,
            extra={"isNotificationHidden": True})
        agent.assert_exp(response["exit_code"] == 0, f"cannot set service account {user}")
    account = {"user": user, "bind_dn": f"{user}@{domain}", "password": password}
    data.setdefault("domains", {}).setdefault(domain, {})["service_account"] = account
    save_secrets(data)
    print(f"Service account {user} ready in user domain {domain}", file=sys.stderr)
    return account
