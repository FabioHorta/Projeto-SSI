"""Every tunable time and limit of the backend, in one place.

Change values here, not in the modules that import them. Session timeouts, which may differ per
deployment, are environment settings instead (app/config.py and .env.example).
Values marked "security" back a requirement or threat in the reports; review before changing them.
"""

# ---- Authentication ----
CHALLENGE_SECONDS = 300            # Lifetime of a key-registration or pseudonymous login challenge.
MAX_CHALLENGE_ATTEMPTS = 5         # Security: wrong answers allowed per pseudonymous login challenge.
MAX_PENDING_CHALLENGES = 4         # Open key-registration challenges per user.
MAX_ACTIVE_VERSIONS = 16           # Registered public-key versions kept per user and key type.
OIDC_STATE_TTL_SECONDS = 300       # Time allowed between starting SSO login and the IdP callback.
OIDC_STATE_CAPACITY = 1000         # Pending SSO logins held at once (bounds memory).
MIN_PASSWORD_LENGTH = 15           # Security: legacy password prototype only.
MAX_PASSWORD_LENGTH = 128

# ---- Rate limits (security: brute force and enumeration, SR-19/SR-25) ----
LOGIN_ATTEMPTS_PER_IDENTITY = 5    # Failed logins per (IP, pseudonym) in the window below.
LOGIN_ATTEMPTS_PER_IP = 50         # Failed logins per IP in the window below.
LOGIN_WINDOW_SECONDS = 900
REGISTRATION_ATTEMPTS = 5          # Registrations per IP per window.
REGISTRATION_WINDOW_SECONDS = 3600
OIDC_START_ATTEMPTS = 10           # SSO logins started per IP per window.
OIDC_START_WINDOW_SECONDS = 300
ANON_CHALLENGE_ATTEMPTS = 30       # Pseudonymous login challenges issued per IP per window.
ANON_CHALLENGE_WINDOW_SECONDS = 300
RATE_LIMIT_MAX_KEYS = 10_000       # Tracked IPs/identities per limiter (bounds memory).

# ---- Files and uploads (security: SR-11 upload bounds) ----
PLAINTEXT_FILE_MAX_BYTES = 10 * 1024 * 1024
TOTAL_REQUEST_MAX_BYTES = 12 * 1024 * 1024    # Whole multipart upload; must exceed the file plus metadata.
ENCRYPTED_METADATA_MAX_BYTES = 16 * 1024
MANIFEST_MAX_BYTES = 32 * 1024
BODY_READ_SECONDS = 30             # Maximum time to receive an upload body.
MAX_PARTICIPANTS = 10              # Participants per shared file, owner included.
FILE_PAGE_DEFAULT_LIMIT = 50       # Files per page in listings.
FILE_PAGE_MAX_LIMIT = 100

# ---- Lifecycle workers (key provisioning and deletion) ----
ACTIVATION_LEASE_SECONDS = 120     # Time a shared upload may stay claimed before another try.
PROVISIONING_GRACE_SECONDS = 30    # Deletion waits this long after provisioning; above the 10 s KMS timeout.
WORKER_POLL_SECONDS = 2            # Pause between worker polls when idle.
WORKER_LEASE_SECONDS = 120         # Time a worker owns a job before another worker may retry it.
