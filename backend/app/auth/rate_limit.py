"""Bounded, process-local throttles for authentication endpoints."""

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from itertools import count
from threading import Lock
from time import monotonic
from typing import Hashable


@dataclass
class _Attempt:
    timestamp: float
    sequence: int
    pending: bool = True


@dataclass
class _Bucket:
    attempts: deque[_Attempt] = field(default_factory=deque)
    blocked_event_logged: bool = False


@dataclass(frozen=True)
class RateLimitDecision:
    retry_after: int = 0
    scope: str | None = None
    audit_first_block: bool = False


class _WindowBuckets:
    def __init__(self, max_attempts: int, window_seconds: int, max_keys: int) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self.buckets: OrderedDict[Hashable, _Bucket] = OrderedDict()

    def _active_bucket(self, key: Hashable, now: float) -> _Bucket | None:
        bucket = self.buckets.get(key)
        if bucket is None:
            return None
        cutoff = now - self.window_seconds
        while bucket.attempts and bucket.attempts[0].timestamp <= cutoff:
            bucket.attempts.popleft()
        if not bucket.attempts:
            self.buckets.pop(key, None)
            return None
        self.buckets.move_to_end(key)
        return bucket

    def check(self, key: Hashable, scope: str, now: float) -> RateLimitDecision:
        bucket = self._active_bucket(key, now)
        if bucket is None or len(bucket.attempts) < self.max_attempts:
            return RateLimitDecision()
        retry_after = max(
            1,
            int(bucket.attempts[0].timestamp + self.window_seconds - now + 0.999),
        )
        first_block = not bucket.blocked_event_logged
        bucket.blocked_event_logged = True
        return RateLimitDecision(retry_after, scope, first_block)

    def record(self, key: Hashable, now: float, attempt: _Attempt) -> None:
        bucket = self._active_bucket(key, now)
        if bucket is None:
            if len(self.buckets) >= self.max_keys:
                self.buckets.popitem(last=False)
            bucket = _Bucket()
            self.buckets[key] = bucket
        bucket.attempts.append(attempt)
        self.buckets.move_to_end(key)

    def clear(self, key: Hashable) -> None:
        self.buckets.pop(key, None)

    def discard(self, key: Hashable, predicate) -> None:
        bucket = self.buckets.get(key)
        if bucket is not None:
            bucket.attempts = deque(item for item in bucket.attempts if not predicate(item))
            if not bucket.attempts:
                self.clear(key)


class LoginRateLimiter:
    """Limit 5 failures per IP/pseudonym and 50 failures per IP per 15 minutes.

    This avoids account-wide lockouts. Both in-memory maps are bounded; they reset on
    restart and are not shared across workers. Clients behind one NAT share the IP
    limit, so use a trusted proxy configuration to supply the actual client address.
    """

    def __init__(self, max_keys: int = 10_000) -> None:
        self._per_identity = _WindowBuckets(5, 900, max_keys)
        self._per_ip = _WindowBuckets(50, 900, max_keys)
        self._lock = Lock()
        self._sequence = count(1)

    def reserve(self, ip_address: str, pseudonym: str) -> tuple[RateLimitDecision, _Attempt | None]:
        """Atomically check both budgets and count the in-flight authentication attempt."""
        with self._lock:
            now = monotonic()
            key = (ip_address, pseudonym.casefold())
            decision = self._per_identity.check(key, "identity", now)
            if not decision.retry_after:
                decision = self._per_ip.check(ip_address, "ip", now)
            if decision.retry_after:
                return decision, None
            attempt = _Attempt(now, next(self._sequence))
            self._per_identity.record(key, now, attempt)
            self._per_ip.record(ip_address, now, attempt)
            return decision, attempt

    def finish(self, ip_address: str, pseudonym: str, attempt: _Attempt, *, succeeded: bool) -> None:
        """Keep failures; refund success without clearing newer failures or pending requests."""
        with self._lock:
            if not attempt.pending:
                return
            attempt.pending = False
            if succeeded:
                self._per_identity.discard((ip_address, pseudonym.casefold()),
                    lambda item: item is attempt or (not item.pending and item.sequence <= attempt.sequence))
                self._per_ip.discard(ip_address, lambda item: item is attempt)

    def check(self, ip_address: str, pseudonym: str) -> RateLimitDecision:
        with self._lock:
            now = monotonic()
            identity_key = (ip_address, pseudonym.casefold())
            decision = self._per_identity.check(identity_key, "identity", now)
            if decision.retry_after:
                return decision
            return self._per_ip.check(ip_address, "ip", now)

    def record_failure(self, ip_address: str, pseudonym: str) -> None:
        with self._lock:
            now = monotonic()
            attempt = _Attempt(now, next(self._sequence), pending=False)
            self._per_identity.record((ip_address, pseudonym.casefold()), now, attempt)
            self._per_ip.record(ip_address, now, attempt)

    def record_success(self, ip_address: str, pseudonym: str) -> None:
        with self._lock:
            self._per_identity.discard((ip_address, pseudonym.casefold()), lambda item: not item.pending)


class RegistrationRateLimiter:
    """Limit open registration to 5 attempts per source IP per hour, with bounded keys."""

    def __init__(self, max_keys: int = 10_000, *, max_attempts: int = 5,
                 window_seconds: int = 3600) -> None:
        if any(type(value) is not int or value <= 0 for value in (max_keys, max_attempts, window_seconds)):
            raise ValueError('Positive bounded window parameters are required.')
        self._attempts = _WindowBuckets(max_attempts, window_seconds, max_keys)
        self._lock = Lock()

    def check(self, ip_address: str) -> RateLimitDecision:
        with self._lock:
            return self._attempts.check(ip_address, "ip", monotonic())

    def reserve(self, ip_address: str) -> RateLimitDecision:
        """Check and account a registration attempt in one locked operation."""
        with self._lock:
            now = monotonic()
            decision = self._attempts.check(ip_address, "ip", now)
            if not decision.retry_after:
                self._attempts.record(ip_address, now, _Attempt(now, 0, pending=False))
            return decision

    def record_attempt(self, ip_address: str) -> None:
        with self._lock:
            now = monotonic()
            self._attempts.record(ip_address, now, _Attempt(now, 0, pending=False))


login_rate_limiter = LoginRateLimiter()
registration_rate_limiter = RegistrationRateLimiter()
