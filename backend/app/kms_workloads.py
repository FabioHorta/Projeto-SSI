"""Short-lived workload sessions; provisioning stays outside the normal backend."""
import json
from pathlib import Path
import threading
import time

from .kms import _JsonHttps, _key_name, _token_value, KmsUnavailable


def load_workload_profile(path, policy):
    """Read one protected AppRole profile and require exactly the expected workload policy."""

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate profile key")
            result[key] = value
        return result

    with Path(path).open("rb") as stream:
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError("Runtime profile too large")
    profile = json.loads(raw, object_pairs_hook=unique)
    if (
        not isinstance(profile, dict)
        or set(profile) != {"role_id", "secret_id", "secret_id_accessor", "policy", "max_ttl"}
        or profile["policy"] != policy
        or type(profile["max_ttl"]) is not int
        or not 0 < profile["max_ttl"] <= 3600
    ):
        raise ValueError("A workload profile for the expected policy is required")
    return profile


class AppRoleSession(_JsonHttps):
    """Re-authenticate before expiry, with one serialized login; never persist tokens."""

    def __init__(self, *, endpoint, ca_file, role_id, secret_id, policy, max_ttl=3600,
                 timeout=10, clock=time.monotonic):
        if policy not in {'cloud-kms-runtime', 'cloud-kms-provisioner', 'cloud-kms-deleter'}:
            raise ValueError('An explicit workload policy is required.')
        if type(max_ttl) is not int or not 0 < max_ttl <= 3600:
            raise ValueError('A bounded workload token TTL is required.')
        self._role_id, self._secret_id = _token_value(role_id), _token_value(secret_id)
        self._policy, self._max_ttl, self._clock = policy, max_ttl, clock
        self._lock = threading.Lock()
        self._cached_token, self._valid_until = None, 0
        super().__init__(endpoint=endpoint, ca_file=ca_file, timeout=timeout)

    def get_token(self):
        """Reuse a valid cached token or serialize an early refresh with policy/TTL validation."""
        with self._lock:
            now = self._clock()
            if self._cached_token is not None and now < self._valid_until:
                return self._cached_token
            _, result = self._json_request('POST', 'auth/kms-workloads/login',
                {'role_id': self._role_id, 'secret_id': self._secret_id})
            auth = result.get('auth')
            if not isinstance(auth, dict):
                raise KmsUnavailable('Workload authentication could not be completed.')
            ttl = auth.get('lease_duration')
            policies = auth.get('policies')
            if (type(ttl) is not int or not 0 < ttl <= self._max_ttl
                    or not isinstance(policies, list) or policies != [self._policy]):
                raise KmsUnavailable('Workload authentication could not be completed.')
            try:
                value = _token_value(auth.get('client_token'))
            except ValueError:
                raise KmsUnavailable('Workload authentication could not be completed.') from None
            expires = now + ttl - min(30, ttl / 2)
            if self._clock() >= expires:
                raise KmsUnavailable('Workload authentication could not be completed.')
            self._cached_token, self._valid_until = value, expires
            return value

    def invalidate(self):
        """Explicitly forget a cached token; never auto-retry ambiguous operations."""
        with self._lock:
            self._cached_token, self._valid_until = None, 0


class KeyProvisioner(_JsonHttps):
    """Prepare non-exportable file keys only for a live durable reservation; never recreate tombstoned keys."""

    def __init__(self, *, endpoint, ca_file, token_provider, timeout=10):
        if not callable(token_provider):
            raise ValueError('A provisioner token provider is required.')
        self._token_provider = token_provider
        super().__init__(endpoint=endpoint, ca_file=ca_file, timeout=timeout)

    @staticmethod
    def _safe(data):
        if (not isinstance(data, dict) or data.get('type') != 'aes256-gcm96'
                or data.get('exportable') is not False or data.get('allow_plaintext_backup') is not False
                or type(data.get('deletion_allowed')) is not bool):
            raise KmsUnavailable('Provisioned key configuration is not acceptable.')

    def ensure_key(self, file_id):
        """Create or inspect an authorized file key and require non-exportable deletion-eligible configuration."""
        path = 'transit/keys/' + _key_name(file_id)
        try:
            token = _token_value(self._token_provider())
        except Exception:
            raise KmsUnavailable('Key provisioning could not be completed.') from None
        status, response = self._json_request('GET', path, token=token, expected=(200, 404))
        if status == 404:
            self._json_request('POST', path, {'type': 'aes256-gcm96', 'exportable': False,
                'allow_plaintext_backup': False}, token, expected=(200, 204))
        else:
            self._safe(response.get('data'))
            if response['data']['deletion_allowed']:
                return
        self._json_request('POST', path + '/config', {'deletion_allowed': True}, token,
                           expected=(200, 204))
        _, result = self._json_request('GET', path, token=token)
        self._safe(result.get('data'))
        if not result['data']['deletion_allowed']:
            raise KmsUnavailable('Key provisioning could not be completed.')


class KeyDestroyer(_JsonHttps):
    """Destroy one per-file KE and prove it is gone; used only by the separate deletion worker.

    Transit deletes every version of the named key. A 404 before or after the request means
    the key no longer exists; any other outcome is unconfirmed and must stay blocked.
    """

    def __init__(self, *, endpoint, ca_file, token_provider, timeout=10):
        if not callable(token_provider):
            raise ValueError('A deleter token provider is required.')
        self._token_provider = token_provider
        super().__init__(endpoint=endpoint, ca_file=ca_file, timeout=timeout)

    def destroy(self, file_id):
        path = 'transit/keys/' + _key_name(file_id)
        try:
            token = _token_value(self._token_provider())
        except Exception:
            raise KmsUnavailable('Key destruction could not be completed.') from None
        status, _ = self._json_request('GET', path, token=token, expected=(200, 404))
        if status == 200:
            self._json_request('DELETE', path, token=token, expected=(200, 204, 404))
        status, _ = self._json_request('GET', path, token=token, expected=(200, 404))
        if status != 404:
            raise KmsUnavailable('Key destruction could not be confirmed.')
