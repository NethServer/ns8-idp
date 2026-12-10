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


def api(method, path, body=None, org_id=None, pat=ADMIN_PAT_FILE):
    """Call the ZITADEL REST API on the pod port, with the host name of
    the instance."""
    url = f"http://127.0.0.1:{os.environ['TCP_PORT']}{path}"
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Host", os.environ["IDP_HOSTNAME"])
    req.add_header("X-Forwarded-Proto", "https")
    req.add_header("Authorization", f"Bearer {admin_pat(pat)}")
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
