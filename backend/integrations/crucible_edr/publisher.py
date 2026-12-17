"""Management-side publisher. Approved bytes are acquired only after a scoped miss."""
import base64
import hashlib
import hmac
import json
import re
import ssl
import time
from urllib.parse import urlsplit

import httpx

from .bridge import FileObservation, PREFIX, signing_input, validate_result, _unique


def fixed_client(origin, context):
    """A trusted service administrator supplies one approved origin and private mTLS context."""
    addr = urlsplit(origin)
    if (addr.scheme != "https" or not addr.hostname or origin != "https://" + addr.netloc
            or addr.username is not None or addr.password is not None
            or not isinstance(context, ssl.SSLContext) or not context.check_hostname
            or context.verify_mode != ssl.CERT_REQUIRED or context.protocol != ssl.PROTOCOL_TLS_CLIENT
            or context.minimum_version < ssl.TLSVersion.TLSv1_2):
        raise ValueError("approved HTTPS transport required")
    return httpx.Client(base_url=origin, verify=context, timeout=httpx.Timeout(10, connect=4),
                        follow_redirects=False, trust_env=False)


class Publisher:
    """Provision per endpoint identity. Retransmit the same event and never invent an ID on errors."""
    def __init__(self, client, *, key, secret, tenant, endpoint):
        if len(secret) < 32 or not re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", key):
            raise ValueError("invalid key")
        self._client, self._key, self._secret = client, key, secret.encode()
        self._tenant, self._endpoint = tenant, endpoint

    def _post(self, operation, body, obs):
        raw = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        ts = str(int(time.time()))
        msg = signing_input(operation, self._key, ts, raw)
        route = "/api" + PREFIX + "/" + operation
        headers = {"X-NivX-Key-ID":self._key, "X-NivX-Timestamp":ts, "Content-Type":"application/json",
                   "X-NivX-Signature":"sha256=" + hmac.new(self._secret, msg, hashlib.sha256).hexdigest()}
        with self._client.stream("POST", route, content=raw, headers=headers, follow_redirects=False) as r:
            r.raise_for_status()
            if r.status_code != 200 or r.headers.get("content-type") != "application/json":
                raise ValueError("unrecognized response")
            payload = bytearray()
            for block in r.iter_bytes(8192):
                if len(payload) + len(block) > 16384:
                    raise ValueError("response too large")
                payload.extend(block)
        reply = json.loads(payload, object_pairs_hook=_unique)
        res = reply["result"]
        validate_result(res, self._tenant, self._endpoint, operation, body)
        if (reply["enforcement"] != "DISABLED" or reply["response_authorized"] is not False
                or reply["incident_created"] is not False or reply["tenant_id"] != self._tenant
                or reply["endpoint_id"] != self._endpoint or res["sha256"] != obs.sha256
                or res["origin"] != obs.event_id or res["size"] != obs.size
                or (operation == "reputation" and reply["event_id"] != obs.event_id)
                or not re.fullmatch("[0-9a-f]{64}", res["sighting"])
                or (operation != "reputation" and body["sighting"] != res["sighting"])
                or (res["state"] != "miss" and res["transfer_allowed"] is not False)):
            raise ValueError("unbound response")
        return res

    def observe(self, projected):
        obs = FileObservation.model_validate(projected)
        if (obs.tenant_id, obs.endpoint_id) != (self._tenant, self._endpoint):
            raise ValueError("unprovisioned origin")
        return self._post("reputation", projected, obs)

    def process(self, projected, *, approve, read, polls=3):
        """approve and read are trusted EDR callbacks, never supplied over the wire."""
        if type(polls) is not int or not 0 <= polls <= 8:
            raise ValueError("poll budget")
        obs = FileObservation.model_validate(projected)
        first = res = self.observe(projected)
        sid = res["sighting"]
        if res["state"] == "miss" and res["transfer_allowed"] is True:
            binding = (obs.tenant_id, obs.endpoint_id, obs.event_id, obs.sha256, obs.size)
            if approve(*binding) is not True:
                return first, dict(res, state="policy-denied", transfer_allowed=False)
            data = read(*binding)
            if type(data) is not bytes or len(data) != obs.size or hashlib.sha256(data).hexdigest() != obs.sha256:
                raise ValueError("file changed before transfer")
            res = self._post("submissions", dict(sighting=sid, content=base64.b64encode(data).decode()), obs)
        for i in range(polls):
            if res["state"] != "pending":
                break
            time.sleep(min(0.2 * 2**i, 2))
            res = self._post("status", {"sighting":sid}, obs)
        return first, res
