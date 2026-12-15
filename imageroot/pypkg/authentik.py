#
# Copyright (C) 2026 Nethesis S.r.l.
# SPDX-License-Identifier: GPL-3.0-or-later
#

"""Minimal client of the Authentik API, for the spike scripts. It talks
to the server port of the pod, with the akadmin bootstrap token."""

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


class ApiError(Exception):
    def __init__(self, status, body):
        super().__init__(f"HTTP {status}: {body}")
        self.status = status
        self.body = body


def _token():
    with open("passwords.env") as fp:
        for line in fp:
            if line.startswith("AUTHENTIK_BOOTSTRAP_TOKEN="):
                return line.split("=", 1)[1].strip()
    raise RuntimeError("AUTHENTIK_BOOTSTRAP_TOKEN not found")


def base_url():
    return f"http://127.0.0.1:{os.environ['TCP_PORT']}"


def api(method, path, data=None, params=None):
    url = base_url() + "/api/v3" + path
    if params:
        url += "?" + urllib.parse.urlencode(params)
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, method=method, headers={
        "Authorization": f"Bearer {_token()}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        # Authentik builds absolute URLs (issuer) from the request host
        "Host": os.environ.get("IDP_HOSTNAME", "localhost"),
        "X-Forwarded-Proto": "https",
    })
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read()
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as ex:
        raise ApiError(ex.code, ex.read().decode(errors="replace")) from None


def find(path, **filters):
    """Return the first object of a list endpoint matching the filters"""
    res = api("GET", path, params={**filters, "page_size": 100})
    return res["results"][0] if res["results"] else None


def ensure(path, lookup, data, key="pk"):
    """Create the object, or update it if an object matches lookup.
    Return its primary key."""
    obj = find(path, **lookup)
    if obj:
        api("PATCH", f"{path}{obj[key]}/", data)
        return obj[key]
    return api("POST", path, data)[key]


def wait_ready(timeout=300):
    deadline = time.time() + timeout
    while True:
        try:
            api("GET", "/core/users/me/")
            return
        except Exception:
            if time.time() > deadline:
                raise
            time.sleep(3)


def log(*args):
    print(*args, file=sys.stderr)
