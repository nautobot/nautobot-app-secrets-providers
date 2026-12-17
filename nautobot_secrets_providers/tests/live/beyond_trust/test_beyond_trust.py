"""Third-party integration tests for the BeyondTrust Password Safe secrets providers.

These tests call a real Password Safe Cloud tenant; nothing is mocked. They complement the mocked unit tests
in `nautobot_secrets_providers/tests/test_providers.py`, which cannot catch API drift, auth or permission
problems, or tenant configuration that differs from the documented response shapes.

Conventions
-----------
* Opt-in. Every test is tagged `integration` and `beyondtrust`, and skipped unless the environment provides
  what it needs, so the file is safe to run anywhere. Set BEYONDTRUST_INTEGRATION_STRICT=true (for example in
  a scheduled CI job) to turn a missing configuration into a failure instead of a silent skip.
* Both auth modes. OAuth and API key authentication each have their own test class, and each runs when its
  credentials are configured. The other tests use OAuth when it is configured, else the API key.
* Fail fast. Each class checks connectivity and authentication once in setUpClass, so a bad URL or credential
  gives one clear error instead of one per test.
* Read-only by default. Only `ManagedAccountRotationIntegrationTests` changes anything, it needs its own
  dedicated account, and it is skipped unless BEYONDTRUST_ALLOW_ROTATION=true.
* Clean up. Every release request a test opens through `release()` is checked in by a cleanup, without
  rotation. Requests opened by `get_value_for_secret()` cannot be checked in (the provider does not expose
  their ID), so they use a short duration and expire on their own.
* Traceable. Every release request carries a reason with a per-run ID, so runs can be found in the
  BeyondInsight audit log.
* No secret leakage. Credential values are never printed or put in assertion messages.
* No database. Tests use `SimpleTestCase` and unsaved `Secret` objects.

Environment
-----------
Connection (every test):
    BEYONDTRUST_BASE_URL            https://<tenant>.ps.beyondtrustcloud.com/BeyondTrust/api/public/v3
    BEYONDTRUST_CLIENT_ID + BEYONDTRUST_CLIENT_SECRET     OAuth client credentials, and/or
    BEYONDTRUST_API_KEY + BEYONDTRUST_RUN_AS              API key with a run-as user
    (BEYONDTRUST_RUN_AS is also sent with OAuth requests when set.)

API version:
    BEYONDTRUST_API_VERSION         expected REST API version, e.g. 3.2; must equal the provider's API_VERSION

Managed accounts (read-only):
    BEYONDTRUST_SYSTEM_NAME, BEYONDTRUST_ACCOUNT_NAME

Managed account rotation (changes a password; use a throwaway account):
    BEYONDTRUST_ALLOW_ROTATION=true
    BEYONDTRUST_ROTATION_SYSTEM_NAME, BEYONDTRUST_ROTATION_ACCOUNT_NAME

Secrets Safe:
    BEYONDTRUST_FOLDER_PATH + BEYONDTRUST_TITLE           lookup by path and title
    BEYONDTRUST_SECRET_ID                                 lookup by ID

Fixed settings (set in code, not read from the environment):
    TLS verification on, request timeout 30 seconds, release request duration 1 minute,
    rotation wait 180 seconds, polling every 10 seconds.

Running
-------
Export the variables above (for example `set -a; source <env file>; set +a`), then from the repository root:
    poetry run python nautobot_secrets_providers/tests/live/beyond_trust/test_beyond_trust.py -v
    poetry run python nautobot_secrets_providers/tests/live/beyond_trust/test_beyond_trust.py -v -k SecretsSafe
    poetry run python nautobot_secrets_providers/tests/live/beyond_trust/test_beyond_trust.py -v \
        OAuthAuthenticationIntegrationTests                         # one class (or Class.test_method)
"""

import os
import time
import unittest
import uuid
from dataclasses import dataclass

import nautobot  # noqa: E402

# Resolved from this file, not the working directory: nautobot_secrets_providers/tests/nautobot_config.py.
nautobot.setup(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "nautobot_config.py"))

from django.test import SimpleTestCase, override_settings, tag  # noqa: E402
from nautobot.extras.models import Secret  # noqa: E402
from nautobot.extras.secrets import exceptions  # noqa: E402

from nautobot_secrets_providers.providers import (  # noqa: E402
    BeyondTrustPasswordSafeManagedAccountSecretsProvider as ManagedAccountProvider,
)
from nautobot_secrets_providers.providers import (  # noqa: E402
    BeyondTrustPasswordSafeSecretsSafeSecretsProvider as SecretsSafeProvider,
)
from nautobot_secrets_providers.providers.beyondtrust import (  # noqa: E402
    API_VERSION as PROVIDER_API_VERSION,
)

RUN_ID = uuid.uuid4().hex[:8]
REASON = f"Nautobot secrets provider integration test run {RUN_ID}"
MISSING = "nautobot-integration-test-does-not-exist"


# --------------------------------------------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------------------------------------------


def env(name, default=None):
    """Return a stripped environment variable, or `default` if it is unset or empty."""
    value = os.environ.get(name, "").strip()
    return value or default


def env_flag(name):
    """Return True if the environment variable is set to a true-ish value."""
    return env(name, "").lower() in ("1", "true", "yes", "on")

# Remove/refactor to remove class based tests.
@dataclass(frozen=True)
class IntegrationSettings:
    """Everything the integration tests read from the environment, resolved once at import."""

    base_url: str = None
    client_id: str = None
    client_secret: str = None
    api_key: str = None
    run_as: str = None
    verify_ssl: bool = True
    timeout: int = 30

    @classmethod
    def from_env(cls):
        """Read the settings from BEYONDTRUST_* environment variables."""
        return cls(
            base_url=env("BEYONDTRUST_BASE_URL"),
            client_id=env("BEYONDTRUST_CLIENT_ID"),
            client_secret=env("BEYONDTRUST_CLIENT_SECRET"),
            api_key=env("BEYONDTRUST_API_KEY"),
            run_as=env("BEYONDTRUST_RUN_AS"),
        )

    @property
    def has_oauth(self):
        """True if OAuth client credentials are configured."""
        return bool(self.base_url and self.client_id and self.client_secret)

    @property
    def has_api_key(self):
        """True if an API key and run-as user are configured."""
        return bool(self.base_url and self.api_key and self.run_as)

    @property
    def is_configured(self):
        """True if at least one auth mode (OAuth or API key) is configured."""
        return self.has_oauth or self.has_api_key

    def plugin_config(self, auth=None):
        """Build the `beyondtrust_password_safe` plugin config for one auth mode.

        `auth` is "oauth" or "api_key"; None picks OAuth when it is configured, else the API key. Only the chosen
        mode's credentials go in the config, because the provider prefers OAuth whenever a client ID and secret
        are present.
        """
        auth = auth or ("oauth" if self.has_oauth else "api_key")
        config = {"base_url": self.base_url, "verify_ssl": self.verify_ssl, "timeout": self.timeout}
        if auth == "oauth":
            config.update(client_id=self.client_id, client_secret=self.client_secret)
            if self.run_as:
                config["run_as"] = self.run_as
        else:
            config.update(api_key=self.api_key, run_as=self.run_as)
        return {"nautobot_secrets_providers": {"beyondtrust_password_safe": config}}


SETTINGS = IntegrationSettings.from_env()
STRICT = env_flag("BEYONDTRUST_INTEGRATION_STRICT")


def requires(condition, reason):
    """Skip unless `condition` holds; in strict mode, fail instead so CI cannot pass by skipping everything."""
    if condition:
        return lambda obj: obj
    if STRICT:

        def fail_instead(obj):
            if isinstance(obj, type):
                obj.setUpClass = classmethod(lambda cls: (_ for _ in ()).throw(AssertionError(f"[strict] {reason}")))
                return obj

            def failing(self, *args, **kwargs):
                self.fail(f"[strict] {reason}")

            failing.__name__, failing.__doc__ = obj.__name__, obj.__doc__
            return failing

        return fail_instead
    return unittest.skip(reason)


CONNECTION_REASON = (
    "Set BEYONDTRUST_BASE_URL and either BEYONDTRUST_CLIENT_ID/BEYONDTRUST_CLIENT_SECRET "
    "or BEYONDTRUST_API_KEY/BEYONDTRUST_RUN_AS."
)


# --------------------------------------------------------------------------------------------------------------
# Base class
# --------------------------------------------------------------------------------------------------------------


@tag("integration", "beyondtrust")
@requires(SETTINGS.is_configured, CONNECTION_REASON)
class BeyondTrustIntegrationTestCase(SimpleTestCase):
    """Applies the live plugin config, and checks connectivity once per class before any test runs."""

    provider = SecretsSafeProvider  # Any BeyondTrust provider; only the shared connection code is used here.
    auth = None  # None means the default auth mode for the configured credentials.

    @classmethod
    def setUpClass(cls):
        """Connect to BeyondTrust cloud instance"""
        super().setUpClass()
        override = override_settings(PLUGINS_CONFIG=SETTINGS.plugin_config(cls.auth))
        override.enable()
        cls.addClassCleanup(override.disable)
        cls._preflight()

    @classmethod
    def _preflight(cls):
        """Authenticate once, so a wrong URL or credential fails the class with one clear message."""
        secret = Secret(name="preflight", provider=cls.provider.slug, parameters={})
        config = cls.provider._get_config(secret)  # pylint: disable=protected-access
        try:
            session, created = cls.provider._authenticate(secret, config)  # pylint: disable=protected-access
        except exceptions.SecretProviderError as err:
            raise AssertionError(f"BeyondTrust preflight failed for {config['base_url']}: {err}") from err
        cls.provider._sign_out(secret, config, session, created)  # pylint: disable=protected-access

    def make_secret(self, **parameters):
        """An unsaved Secret for this class's provider; providers only read its parameters."""
        return Secret(name=f"integration-{RUN_ID}", provider=self.provider.slug, parameters=parameters)

    def assertIsCredential(self, value):  # pylint: disable=invalid-name
        """Check that a provider returned a usable credential: a non-empty string. The value is never shown."""
        if not isinstance(value, str):
            self.fail(f"expected the credential as a str, got {type(value).__name__}")
        if not value.strip():
            self.fail("the credential is empty or whitespace only")

    def assertDifferentCredential(self, first, second, msg):  # pylint: disable=invalid-name
        """Compare two credentials without showing either one if the assertion fails."""
        if first == second:
            self.fail(msg)

    def assertSameCredential(self, first, second, msg):  # pylint: disable=invalid-name
        """Compare two credentials without showing either one if the assertion fails."""
        if first != second:
            self.fail(msg)


# --------------------------------------------------------------------------------------------------------------
# Authentication
# --------------------------------------------------------------------------------------------------------------


@requires(SETTINGS.has_oauth, "Set BEYONDTRUST_CLIENT_ID and BEYONDTRUST_CLIENT_SECRET.")
class OAuthAuthenticationIntegrationTests(BeyondTrustIntegrationTestCase):
    """OAuth client credentials are accepted (exercised by the preflight in setUpClass)."""

    auth = "oauth"

    def test_oauth_client_credentials_are_accepted(self):
        """The token endpoint issues a bearer token for the configured client."""
        # setUpClass would already have failed if not; this test makes the result visible in the report.


@requires(SETTINGS.has_api_key, "Set BEYONDTRUST_API_KEY and BEYONDTRUST_RUN_AS.")
class ApiKeyAuthenticationIntegrationTests(BeyondTrustIntegrationTestCase):
    """An API key with a run-as user can sign in and sign out (exercised by the preflight in setUpClass)."""

    auth = "api_key"

    def test_api_key_sign_in_and_sign_out(self):
        """SignAppIn succeeds for the configured key and run-as user, and Signout is accepted."""
        # setUpClass would already have failed if not; this test makes the result visible in the report.


# --------------------------------------------------------------------------------------------------------------
# API version
# --------------------------------------------------------------------------------------------------------------


EXPECTED_API_VERSION = env("BEYONDTRUST_API_VERSION")


class ApiVersionIntegrationTests(BeyondTrustIntegrationTestCase):
    """The REST API version the provider sends (`?version=` on every request) is the expected one and is accepted.

    This is the Password Safe public API version (for example 3.2 under /api/public/v3), not the product
    version that GET /Configuration/Version reports.
    """

    @requires(EXPECTED_API_VERSION, "Set BEYONDTRUST_API_VERSION to the expected REST API version, for example 3.2.")
    def test_provider_targets_expected_api_version(self):
        """The provider's API_VERSION matches BEYONDTRUST_API_VERSION, so a version change is deliberate."""
        self.assertEqual(
            PROVIDER_API_VERSION,
            EXPECTED_API_VERSION,
            "the provider's API_VERSION differs from BEYONDTRUST_API_VERSION",
        )

    def test_tenant_accepts_api_version(self):
        """An authenticated request made with the provider's API version is answered with 200.

        GET /Configuration/Version is used because it needs no permission, so a failure here points at the
        API version (or the connection) rather than at the account's rights.
        """
        secret = self.make_secret()
        config = self.provider._get_config(secret)  # pylint: disable=protected-access
        session, created = self.provider._authenticate(secret, config)  # pylint: disable=protected-access
        self.addCleanup(self.provider._sign_out, secret, config, session, created)  # pylint: disable=protected-access

        try:
            self.provider._request(  # pylint: disable=protected-access
                secret, config, session, "GET", "/Configuration/Version", params={"version": PROVIDER_API_VERSION}
            )
        except exceptions.SecretProviderError as err:
            self.fail(f"BeyondTrust did not accept API version {PROVIDER_API_VERSION}: {err}")


# --------------------------------------------------------------------------------------------------------------
# Managed accounts
# --------------------------------------------------------------------------------------------------------------


SYSTEM_NAME = env("BEYONDTRUST_SYSTEM_NAME")
ACCOUNT_NAME = env("BEYONDTRUST_ACCOUNT_NAME")
DURATION_MINUTES = "1"


@requires(SYSTEM_NAME and ACCOUNT_NAME, "Set BEYONDTRUST_SYSTEM_NAME and BEYONDTRUST_ACCOUNT_NAME.")
class ManagedAccountIntegrationTests(BeyondTrustIntegrationTestCase):
    """Read-only tests for the Managed Account provider. No test here rotates a password."""

    provider = ManagedAccountProvider

    def secret(self, **overrides):
        """A read-only managed-account secret, with optional parameter overrides."""
        parameters = {
            "system_name": SYSTEM_NAME,
            "account_name": ACCOUNT_NAME,
            "duration_minutes": DURATION_MINUTES,
            "rotate_on_checkin": "false",
            "reason": REASON,
        }
        parameters.update(overrides)
        return self.make_secret(**parameters)

    def release(self, secret):
        """Open a release request and register a cleanup that checks it in (no rotation was requested)."""
        request_id = self.provider.release(secret)
        self.assertTrue(request_id, "release() returned no request ID")
        self.addCleanup(self.provider.check_in, secret, request_id, reason=REASON)
        return request_id

    def test_get_value_for_secret_returns_credential(self):
        """A plain read releases the credential without rotating it."""
        self.assertIsCredential(self.provider.get_value_for_secret(self.secret()))

    def test_repeated_reads_reuse_the_open_request(self):
        """A second read while a request is open is not refused with a 4091 conflict, and returns the same password."""
        secret = self.secret()
        first = self.provider.get_value_for_secret(secret)
        second = self.provider.get_value_for_secret(secret)
        self.assertIsCredential(second)
        self.assertSameCredential(first, second, "password changed between two non-rotating reads")

    def test_release_then_get_credential(self):
        """get_credential() reads the request that release() opened; the cleanup checks it in."""
        secret = self.secret()
        request_id = self.release(secret)
        self.assertIsCredential(self.provider.get_credential(secret, request_id))

    def test_check_in_without_rotation_is_accepted(self):
        """Checking in a non-rotating request succeeds and returns 200 or 204."""
        secret = self.secret()
        request_id = self.provider.release(secret)
        response = self.provider.check_in(secret, request_id, reason=REASON)
        self.assertIn(response.status_code, (200, 204))

    def test_names_match_case_insensitively(self):
        """System and account names that differ only by case still resolve to the account."""
        secret = self.secret(system_name=SYSTEM_NAME.swapcase(), account_name=ACCOUNT_NAME.swapcase())
        self.assertIsCredential(self.provider.get_value_for_secret(secret))

    def test_unknown_account_is_reported_as_not_found(self):
        """An account that does not exist is reported as not found, not as a connection or auth failure."""
        with self.assertRaises(exceptions.SecretProviderError) as err:
            self.provider.get_value_for_secret(self.secret(account_name='MISSING'))
        # Depending on the tenant the filtered lookup answers an empty list (SecretValueNotFoundError) or a 404.
        if not isinstance(err.exception, exceptions.SecretValueNotFoundError):
            self.assertIn("[404]", str(err.exception))

    def test_managed_accounts_contract(self):
        """The filtered /ManagedAccounts response still has the fields the provider relies on."""
        secret = self.secret()
        config = self.provider._get_config(secret)  # pylint: disable=protected-access
        session, created = self.provider._authenticate(secret, config)  # pylint: disable=protected-access
        self.addCleanup(self.provider._sign_out, secret, config, session, created)  # pylint: disable=protected-access

        response = self.provider._request(  # pylint: disable=protected-access
            secret,
            config,
            session,
            "GET",
            "/ManagedAccounts",
            params={"systemName": SYSTEM_NAME, "accountName": ACCOUNT_NAME},
        )
        payload = response.json()
        account = payload[0] if isinstance(payload, list) else payload
        self.assertIsInstance(account, dict, "unexpected /ManagedAccounts response shape")
        for field in ("SystemId", "AccountId", "SystemName", "AccountName"):
            with self.subTest(field=field):
                self.assertIn(field, account)


# --------------------------------------------------------------------------------------------------------------
# Managed account rotation (destructive, opt-in)
# --------------------------------------------------------------------------------------------------------------


ROTATION_SYSTEM_NAME = env("BEYONDTRUST_ROTATION_SYSTEM_NAME")
ROTATION_ACCOUNT_NAME = env("BEYONDTRUST_ROTATION_ACCOUNT_NAME")
ROTATION_TIMEOUT = 180  # Seconds; an int, because it is added to time.monotonic().
POLL_INTERVAL = 10


@requires(
    env_flag("BEYONDTRUST_ALLOW_ROTATION") and ROTATION_SYSTEM_NAME and ROTATION_ACCOUNT_NAME,
    "Rotation changes a password: set BEYONDTRUST_ALLOW_ROTATION=true and "
    "BEYONDTRUST_ROTATION_SYSTEM_NAME/BEYONDTRUST_ROTATION_ACCOUNT_NAME to a dedicated throwaway account.",
)
class ManagedAccountRotationIntegrationTests(BeyondTrustIntegrationTestCase):
    """Rotates the password of a dedicated account. Needs no other open request on that account (else 4091)."""

    provider = ManagedAccountProvider

    def secret(self, rotate):
        """A secret for the dedicated rotation account."""
        return self.make_secret(
            system_name=ROTATION_SYSTEM_NAME,
            account_name=ROTATION_ACCOUNT_NAME,
            duration_minutes=DURATION_MINUTES,
            rotate_on_checkin="true" if rotate else "false",
            reason=REASON,
        )

    def read_and_check_in(self):
        """Read the current password through a non-rotating request that is closed straight away."""
        secret = self.secret(rotate=False)
        request_id = self.provider.release(secret)
        try:
            return self.provider.get_credential(secret, request_id)
        finally:
            self.provider.check_in(secret, request_id, reason=REASON)

    def test_check_in_rotates_the_password(self):
        """A request opened with rotate_on_checkin=true changes the password once it is checked in."""
        secret = self.secret(rotate=True)
        request_id = self.provider.release(secret)
        try:
            before = self.provider.get_credential(secret, request_id)
        finally:
            self.provider.check_in(secret, request_id, reason=REASON)

        # Rotation runs asynchronously on the Password Safe side, so poll until it lands or the timeout passes.
        deadline = time.monotonic() + ROTATION_TIMEOUT
        while True:
            after = self.read_and_check_in()
            if after != before:
                break
            if time.monotonic() >= deadline:
                self.fail(f"password did not change within {ROTATION_TIMEOUT}s of check-in")
            time.sleep(POLL_INTERVAL)
        self.assertIsCredential(after)


# --------------------------------------------------------------------------------------------------------------
# Secrets Safe
# --------------------------------------------------------------------------------------------------------------


FOLDER_PATH = env("BEYONDTRUST_FOLDER_PATH")
TITLE = env("BEYONDTRUST_TITLE")
SECRET_ID = env("BEYONDTRUST_SECRET_ID")


@requires(FOLDER_PATH and TITLE, "Set BEYONDTRUST_FOLDER_PATH and BEYONDTRUST_TITLE.")
class SecretsSafeByPathIntegrationTests(BeyondTrustIntegrationTestCase):
    """Secrets Safe lookups by folder path and title."""

    provider = SecretsSafeProvider

    def test_read_by_folder_path_and_title(self):
        """A Text or Credential secret is read by folder path and title."""
        secret = self.make_secret(folder_path=FOLDER_PATH, title=TITLE)
        self.assertIsCredential(self.provider.get_value_for_secret(secret))

    def test_folder_path_and_title_are_normalized(self):
        """Case and surrounding slashes in the folder path and title are ignored."""
        secret = self.make_secret(folder_path=f"/{FOLDER_PATH.swapcase()}/", title=TITLE.swapcase())
        self.assertIsCredential(self.provider.get_value_for_secret(secret))

    def test_unknown_title_is_reported_as_not_found(self):
        """A title that does not exist in the folder raises SecretValueNotFoundError."""
        with self.assertRaises(exceptions.SecretValueNotFoundError):
            self.provider.get_value_for_secret(self.make_secret(folder_path=FOLDER_PATH, title=MISSING))

    def test_secrets_search_contract(self):
        """The /Secrets-Safe/Secrets search response still has the shape and fields the provider relies on."""
        secret = self.make_secret(folder_path=FOLDER_PATH, title=TITLE)
        config = self.provider._get_config(secret)  # pylint: disable=protected-access
        session, created = self.provider._authenticate(secret, config)  # pylint: disable=protected-access
        self.addCleanup(self.provider._sign_out, secret, config, session, created)  # pylint: disable=protected-access

        response = self.provider._request(  # pylint: disable=protected-access
            secret,
            config,
            session,
            "GET",
            "/Secrets-Safe/Secrets",
            params={"Path": FOLDER_PATH, "Title": TITLE, "Limit": 1, "Offset": 0},  # No Decrypt: metadata only.
        )
        payload = response.json()
        entries = payload.get("Data") if isinstance(payload, dict) else payload
        self.assertIsInstance(entries, list, "unexpected /Secrets-Safe/Secrets response shape")
        self.assertTrue(entries, "search returned no entries for the configured path and title")
        for field in ("Id", "Title", "FolderPath", "SecretType"):
            with self.subTest(field=field):
                self.assertIn(field, entries[0])


@requires(SECRET_ID, "Set BEYONDTRUST_SECRET_ID.")
class SecretsSafeByIdIntegrationTests(BeyondTrustIntegrationTestCase):
    """Secrets Safe lookups by secret ID."""

    provider = SecretsSafeProvider

    def test_read_by_secret_id(self):
        """A secret is read directly by its ID."""
        self.assertIsCredential(self.provider.get_value_for_secret(self.make_secret(secret_id=SECRET_ID)))

    def test_unknown_secret_id_is_reported(self):
        """A well-formed but unknown ID is reported as not found, not as a connection or auth failure."""
        with self.assertRaises(exceptions.SecretProviderError) as err:
            self.provider.get_value_for_secret(self.make_secret(secret_id=str(uuid.UUID(int=0))))
        if not isinstance(err.exception, exceptions.SecretValueNotFoundError):
            self.assertIn("[404]", str(err.exception))


if __name__ == "__main__":
    unittest.main()
