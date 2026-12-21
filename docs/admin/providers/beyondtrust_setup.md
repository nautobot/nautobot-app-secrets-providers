# BeyondTrust Password Safe

These providers let Nautobot read secrets from BeyondTrust Password Safe, BeyondTrust's privileged-access and
password-management product. Store a device or service credential in Password Safe, and Nautobot reads it when
it is needed, instead of keeping a copy in Nautobot.

Two providers are available:

- **BeyondTrust Password Safe - Managed Account** — reads the password of a managed account, a device or
  service account that Password Safe manages. The account is named by its system name and account name.
- **BeyondTrust Password Safe - Secrets Safe** — reads a stored Text or Credential secret from Secrets Safe.
  The secret is named by folder path and title, or by secret ID.

Both providers only read. They do not change a secret in Password Safe. File secrets are not supported.

## Prerequisites

Password Safe (BeyondInsight / Password Safe on-prem, or Password Safe Cloud / Pathfinder) must be
reachable from Nautobot over HTTPS.

### Base URL

Set `base_url` to the BeyondTrust API host — **not** the sign-in portal. You can give the host on its own, or
the full API endpoint that includes the `/BeyondTrust/api/public/v3` path. The provider adds that path when it
is missing, so both forms work:

- **On-prem:** `https://<your-host>` or `https://<your-host>/BeyondTrust/api/public/v3`
- **Cloud / Pathfinder:** the host of the **Base API Endpoint** shown on the API Registration page, for
  example `https://<instance>.ps.beyondtrustcloud.com`. You can also paste the full Base API Endpoint, which
  already includes the `/BeyondTrust/api/public/v3` path. The admin portal (`https://app.beyondtrust.io/`) is
  **not** the API host.

### Authentication

Two paths are supported; the API registration must be enabled for whichever you use:

- **OAuth client** (recommended) — create an **API Access Policy** registration and an **Application**
  user bound to it, then use its `client_id` / `client_secret`. On Cloud the registration requires an
  **IP rule** that allow-lists the caller's public IP (Nautobot's egress address), or authentication
  returns a generic 401.
- **API key** — create an API key and the user it runs as (`run_as`). Keys are only usable with the
  `PS-Auth` header, so a run-as user is required. On Cloud the API-key path enforces MFA by default,
  which automation cannot answer, so prefer the OAuth path.

These providers have been validated against Password Safe Cloud. The OAuth path sends the bearer token on
every request and does not open a server-side session (no `Auth/SignAppIn` / `Auth/Signout`); the API-key
path does sign in and out.

!!! note
    On-prem Password Safe (BeyondInsight) exposes the same REST API and is expected to work, but it has
    not been explicitly validated here.

### Permissions (least privilege)

Grant the API user's group only what each provider needs:

- **Secrets Safe** — **Secrets Safe (Read)** on the target safe or folder. Read is sufficient; the
  provider never writes.
- **Managed accounts** — a Password Safe role that can create release requests on the target system and
  account, and the account must have **"Enable for API Access"** set, or it will not appear in
  `GET /ManagedAccounts`.

## Configuration

Provide a mapping in `PLUGINS_CONFIG` within your `nautobot_config.py`, for example:

```python
PLUGINS_CONFIG = {
    "nautobot_secrets_providers": {
        "beyondtrust_password_safe": {
            "base_url": os.getenv("BEYONDTRUST_PASSWORD_SAFE_BASE_URL"),  # host or full API endpoint; the path is added if missing
            "client_id": os.getenv("BEYONDTRUST_PASSWORD_SAFE_CLIENT_ID"),
            "client_secret": os.getenv("BEYONDTRUST_PASSWORD_SAFE_CLIENT_SECRET"),
            "verify_ssl": True,
            "timeout": 30,
        },
    },
}
```

Or, for API-key auth:

```python
PLUGINS_CONFIG = {
    "nautobot_secrets_providers": {
        "beyondtrust_password_safe": {
            "base_url": os.getenv("BEYONDTRUST_PASSWORD_SAFE_BASE_URL"),
            "api_key": os.getenv("BEYONDTRUST_PASSWORD_SAFE_API_KEY"),
            "run_as": os.getenv("BEYONDTRUST_PASSWORD_SAFE_RUN_AS"),
        },
    },
}
```

The `client_secret` / `api_key` is a bootstrap credential — it cannot be fetched from BeyondTrust itself,
so supply it from the environment or your deployment's secret store rather than committing it to
`nautobot_config.py`.

Optional tuning keys: `timeout` (request timeout in seconds, default `30`), `verify_ssl` (default `true`),
and `page_size` (Secrets Safe pagination page size, default `1000`).

## Secret parameters

When creating a Secret with the **BeyondTrust Password Safe - Managed Account** provider:

| Parameter | Required | Notes |
|---|---|---|
| `system_name` | yes | Managed system (asset) name. Supports Jinja2, e.g. `{{ obj.name }}` |
| `account_name` | yes | Managed account name on that system |
| `duration_minutes` | no | Release window in minutes, default `5` |
| `reason` | no | Reason recorded on the request |

Each managed-account read opens a credentials release request, which Password Safe audits. Keep
`duration_minutes` short, and use an account whose requests are **auto-approved** for the API user: an
account behind an approval workflow returns `4034` ("Request is not yet approved") on every read, because
the provider does not wait for an approver.

When creating a Secret with the **BeyondTrust Password Safe - Secrets Safe** provider:

| Parameter | Required | Notes |
|---|---|---|
| `folder_path` | yes* | Secrets Safe folder path, e.g. `IT/Platform`. Supports Jinja2 |
| `title` | yes* | Secret title inside the folder |
| `secret_id` | no | Direct lookup instead of a path and title search |

\* `folder_path` and `title` are required unless `secret_id` is provided.

For a **Credential** secret, only the password is returned, not the username. Store the username separately
(in its own Secret, or alongside in the consumer) if you need both.
