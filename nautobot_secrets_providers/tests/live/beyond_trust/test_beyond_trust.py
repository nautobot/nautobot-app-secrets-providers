"""Third-party integration tests for the BeyondTrust Password Safe secrets providers.

Conventions
-----------
* Opt-in. Every test is tagged `integration` and `beyondtrust`, and skipped unless the environment provides
  what it needs, so the file is safe to run anywhere. Set BEYONDTRUST_INTEGRATION_STRICT=true (for example in
  a scheduled CI job) to turn a missing configuration into a failure instead of a silent skip.
* Both auth modes. OAuth and API key authentication each have their own test class, and each runs when its
  credentials are configured. The other tests use OAuth when it is configured, else the API key.
* Fail fast. Each class checks connectivity and authentication once in setUpClass, so a bad URL or credential
  gives one clear error instead of one per test.
* Read-only against their own objects. The tests only read; what they read is created before they run and
  deleted after them (see Fixtures). No test checks out, checks in or rotates a password.
* Fixtures run once. `setUpModule` creates the objects the tests read and `tearDownModule` deletes them, once
  per run, not per class or test. Values given in the environment take precedence: an area whose variables
  are set uses them and gets no fixture.
* Short-lived requests. A managed account read opens a release request that the provider does not close, so
  the tests use a 1-minute duration and let the requests expire on their own.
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

Managed accounts (read-only; optional, a fixture account is created when unset):
    BEYONDTRUST_SYSTEM_NAME, BEYONDTRUST_ACCOUNT_NAME

Secrets Safe (optional, a fixture folder and secret are created when unset):
    BEYONDTRUST_FOLDER_PATH + BEYONDTRUST_TITLE           lookup by path and title
    BEYONDTRUST_SECRET_ID                                 lookup by ID

Fixtures (created once before the tests and deleted once after them, whenever the connection is configured):
    Secrets Safe: a safe "ntc-integration-tests" (FIXTURE_SAFE_NAME), a folder inside it and a text secret in
        that folder, used when none of the Secrets Safe variables above are set.
    Managed accounts: an API-enabled account, used when the managed account variables above are not set, on a
        new asset and managed system in workgroup 1 on platform 1 (FIXTURE_WORKGROUP_ID and FIXTURE_PLATFORM_ID).
        Set FIXTURE_EXISTING_SYSTEM_NAME to use an existing managed system instead. Every FIXTURE_* setting is a
        module variable, fixed in code.
    The API user's group must already have Requestor access to the fixture account, through a smart rule that
    matches accounts named "nautobot-it-*". Creating fixtures also needs Secrets Safe (to create the safe), Asset
    Management, Password Safe System Management and Password Safe Account Management, all Full control. When
    BEYONDTRUST_RUN_AS is set, the text secret is owned by that user, which also needs User Accounts Management
    (Read) to look up the user's ID.

Fixed settings (set in code, not read from the environment):
    TLS verification on, request timeout 30 seconds, release request duration 1 minute.

Running
-------
Export the variables above (for example `set -a; source <env file>; set +a`), then from the repository root:
    poetry run python nautobot_secrets_providers/tests/live/beyond_trust/test_beyond_trust.py -v
    poetry run python nautobot_secrets_providers/tests/live/beyond_trust/test_beyond_trust.py -v -k SecretsSafe
    poetry run python nautobot_secrets_providers/tests/live/beyond_trust/test_beyond_trust.py -v \
        OAuthAuthenticationIntegrationTests                         # one class (or Class.test_method)
"""

import os
import secrets
import unittest
import uuid
from dataclasses import dataclass

import nautobot  # noqa: E402
import requests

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

# Test inputs, read once from the environment. Unset ones are replaced by fixtures in setUpModule.
SYSTEM_NAME = env("BEYONDTRUST_SYSTEM_NAME")
ACCOUNT_NAME = env("BEYONDTRUST_ACCOUNT_NAME")
FOLDER_PATH = env("BEYONDTRUST_FOLDER_PATH")
TITLE = env("BEYONDTRUST_TITLE")
SECRET_ID = env("BEYONDTRUST_SECRET_ID")


# --------------------------------------------------------------------------------------------------------------
# Fixtures (created once in setUpModule, deleted once in tearDownModule)
# --------------------------------------------------------------------------------------------------------------


# Fixture settings, fixed in code; change them here to match the tenant.
FIXTURE_NAME = f"nautobot-it-{RUN_ID}"  # Folder, asset, managed system and managed account name.
FIXTURE_SAFE_NAME = "ntc-integration-tests"  # Secrets Safe safe holding the fixture folder.
FIXTURE_FOLDER_NAME = "nautobot-it-folder"
FIXTURE_TITLE = f"secret-{RUN_ID}"  # Secrets Safe text secret title.
FIXTURE_DESCRIPTION = "Nautobot secrets provider integration tests"
FIXTURE_WORKGROUP_ID = 1  # Workgroup for the new asset (1 is normally the default "BeyondTrust Workgroup").
FIXTURE_PLATFORM_ID = 1  # Platform of the new managed system (1 is normally Windows; see GET /Platforms).
FIXTURE_EXISTING_SYSTEM_NAME = None  # Name of an existing managed system to use instead of creating one.
FIXTURE_ASSET_IP = "192.0.2.10"  # TEST-NET address: documentation only, never contacted.
FIXTURE_RELEASE_DURATION = 1  # Minutes, for the managed system and account (release and ISA release).
FIXTURE_MAX_RELEASE_DURATION = 60  # Minutes.
FIXTURE_SECRETS_API_VERSION = "3.1"  # 3.1 sets owners through the Owners collection; 3.0 used obsolete fields.


class BeyondTrustFixtures:
    """Creates and deletes the BeyondTrust objects the tests read, straight through the API (not the provider).

    Every object gets its own create_* and delete_* method. Created objects are recorded in order, and
    `teardown()` deletes them newest first, so a secret goes before its folder and an account before its system.
    """

    def __init__(self, settings):
        """Connection settings; nothing is contacted until the first request."""
        self.settings = settings
        self.session = None
        self.signed_in = False
        self.created = []  # (kind, id) pairs, oldest first.
        self.values = {}  # Test inputs for the objects created, keyed by the module variable they replace.

        enabled = settings.is_configured  # Without a connection every test is skipped, so nothing is created.
        self.creates_secrets_safe = enabled and not (FOLDER_PATH or TITLE or SECRET_ID)
        self.creates_managed_account = enabled and not (SYSTEM_NAME or ACCOUNT_NAME)

    # Connection ------------------------------------------------------------------------------------------------

    def connect(self):
        """Authenticate with OAuth when configured, else with the API key and SignAppIn."""
        if self.session:
            return
        base_url = self.settings.base_url.rstrip("/")
        self.session = requests.Session()
        self.session.verify = self.settings.verify_ssl
        if self.settings.has_oauth:
            response = self.session.post(
                f"{base_url}/Auth/connect/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": self.settings.client_id,
                    "client_secret": self.settings.client_secret,
                },
                timeout=self.settings.timeout,
            )
            self._check(response, "OAuth token request")
            self.session.headers["Authorization"] = f"Bearer {response.json()['access_token']}"
        else:
            self.session.headers["Authorization"] = (
                f"PS-Auth key={self.settings.api_key}; runas={self.settings.run_as};"
            )
            self._check(self.session.post(f"{base_url}/Auth/SignAppIn", timeout=self.settings.timeout), "SignAppIn")
            self.signed_in = True

    def disconnect(self):
        """Sign out (API key sessions only) and close the session."""
        if not self.session:
            return
        try:
            if self.signed_in:
                self.session.post(f"{self.settings.base_url.rstrip('/')}/Auth/Signout", timeout=self.settings.timeout)
        finally:
            self.session.close()
            self.session, self.signed_in = None, False

    def request(self, method, path, expected=(200, 201, 204), **kwargs):
        """Send an API request and raise on an unexpected status. Response bodies are only shown on errors."""
        self.connect()
        url = f"{self.settings.base_url.rstrip('/')}{path}"
        response = self.session.request(method, url, timeout=self.settings.timeout, **kwargs)
        self._check(response, f"{method} {path}", expected)
        return response

    @staticmethod
    def _check(response, what, expected=(200, 201, 204)):
        if response.status_code not in expected:
            raise RuntimeError(f"BeyondTrust fixture {what} failed [{response.status_code}]: {response.text[:500]}")

    # Secrets Safe ----------------------------------------------------------------------------------------------

    def create_safe(self):
        """Create the Secrets Safe safe FIXTURE_SAFE_NAME and return its ID (a UUID). Needs Secrets Safe (Full control)."""
        safe = self.request(
            "POST",
            "/Secrets-Safe/Safes",
            json={"Name": FIXTURE_SAFE_NAME, "Description": FIXTURE_DESCRIPTION},
        ).json()
        self.created.append(("safe", safe["Id"]))
        return safe["Id"]

    def delete_safe(self, safe_id):
        """Delete the safe (empty by then: the fixture folder inside it is deleted first)."""
        self.request("DELETE", f"/Secrets-Safe/Safes/{safe_id}", expected=(200, 204, 404))

    def create_folder(self, safe_id):
        """Create the fixture folder inside the safe; its path is "<safe name>/<folder name>"."""
        folder = self.request(
            "POST",
            "/Secrets-Safe/Folders",
            json={"Name": FIXTURE_FOLDER_NAME, "Description": FIXTURE_DESCRIPTION, "ParentId": safe_id},
        ).json()
        self.created.append(("folder", folder["Id"]))
        self.values["FOLDER_PATH"] = f"{FIXTURE_SAFE_NAME}/{FIXTURE_FOLDER_NAME}"
        return folder["Id"]

    def delete_folder(self, folder_id):
        """Delete the fixture folder (empty by then: its secret is deleted first)."""
        self.request("DELETE", f"/Secrets-Safe/Folders/{folder_id}", expected=(200, 204, 404))

    def find_run_as_user_id(self):
        """Return the BeyondInsight user ID of the run-as user. Needs User Accounts Management (Read).

        Only the run-as user is queried (GET /Users?username=<run_as>); the exact match is picked, ignoring case.
        """
        run_as = self.settings.run_as
        user = self.request("GET", "/Users", params={"username": run_as}).json()
        if (user.get("UserName") or "").lower() == run_as.lower():
            return user["UserID"]
        raise RuntimeError(f"BeyondTrust fixture: run-as user {run_as!r} not found")

    def create_text_secret(self, folder_id):
        """Create a text secret with a random value in the folder, owned by the run-as user when one is set."""
        body = {"Title": FIXTURE_TITLE, "Text": secrets.token_urlsafe(24), "Description": FIXTURE_DESCRIPTION}
        if self.settings.run_as:
            # Owners needs API version 3.1 or later (FIXTURE_SECRETS_API_VERSION); owners are identified by UserId.
            body["Owners"] = [{"UserId": self.find_run_as_user_id(), "Name": self.settings.run_as}]
        secret = self.request(
            "POST",
            f"/Secrets-Safe/Folders/{folder_id}/secrets/text",
            params={"version": FIXTURE_SECRETS_API_VERSION},
            json=body,
        ).json()
        self.created.append(("secret", secret["Id"]))
        self.values.update(TITLE=FIXTURE_TITLE, SECRET_ID=str(secret["Id"]))
        return secret["Id"]

    def delete_secret(self, secret_id):
        """Delete a Secrets Safe secret."""
        self.request("DELETE", f"/Secrets-Safe/Secrets/{secret_id}", expected=(200, 204, 404))

    # Assets, managed systems and managed accounts --------------------------------------------------------------

    def create_asset(self):
        """Create an asset in the fixture workgroup, at an address that is never contacted."""
        asset = self.request(
            "POST",
            f"/Workgroups/{FIXTURE_WORKGROUP_ID}/Assets",
            json={"AssetName": FIXTURE_NAME, "IPAddress": FIXTURE_ASSET_IP, "DnsName": f"{FIXTURE_NAME}.invalid"},
        ).json()
        self.created.append(("asset", asset["AssetID"]))
        return asset["AssetID"]

    def delete_asset(self, asset_id):
        """Delete an asset."""
        self.request("DELETE", f"/Assets/{asset_id}", expected=(200, 204, 404))

    def create_managed_system(self, asset_id):
        """Make the asset a managed system, without automatic management (so no functional account is needed)."""
        system = self.request(
            "POST",
            f"/Assets/{asset_id}/ManagedSystems",
            json={
                "PlatformID": FIXTURE_PLATFORM_ID,
                "Description": FIXTURE_DESCRIPTION,
                "Timeout": self.settings.timeout,
                "PasswordRuleID": 0,
                "ReleaseDuration": FIXTURE_RELEASE_DURATION,
                "MaxReleaseDuration": FIXTURE_MAX_RELEASE_DURATION,
                "ISAReleaseDuration": FIXTURE_RELEASE_DURATION,
                "AutoManagementFlag": False,
            },
        ).json()
        self.created.append(("system", system["ManagedSystemID"]))
        self.values["SYSTEM_NAME"] = system.get("SystemName") or FIXTURE_NAME
        return system["ManagedSystemID"]

    def delete_managed_system(self, system_id):
        """Delete a managed system."""
        self.request("DELETE", f"/ManagedSystems/{system_id}", expected=(200, 204, 404))

    def find_managed_system(self, name):
        """Return the ID of an existing managed system, matched by name without regard to case."""
        payload = self.request("GET", "/ManagedSystems").json()
        for system in payload.get("Data", []) if isinstance(payload, dict) else payload:
            if (system.get("SystemName") or "").lower() == name.lower():
                self.values["SYSTEM_NAME"] = system["SystemName"]
                return system["ManagedSystemID"]
        raise RuntimeError(f"BeyondTrust fixture: managed system {name!r} not found")

    def create_managed_account(self, system_id):
        """Create an API-enabled account with a random password that Password Safe stores but never changes."""
        account = self.request(
            "POST",
            f"/ManagedSystems/{system_id}/ManagedAccounts",
            json={
                "AccountName": FIXTURE_NAME,
                "Password": secrets.token_urlsafe(24),
                "Description": FIXTURE_DESCRIPTION,
                "ApiEnabled": True,
                "AutoManagementFlag": False,
                "ReleaseDuration": FIXTURE_RELEASE_DURATION,
                "MaxReleaseDuration": FIXTURE_MAX_RELEASE_DURATION,
                "ISAReleaseDuration": FIXTURE_RELEASE_DURATION,
                "MaxConcurrentRequests": 0,  # Unlimited, so overlapping requests from the tests are not refused.
            },
        ).json()
        self.created.append(("account", account["ManagedAccountID"]))
        self.values["ACCOUNT_NAME"] = FIXTURE_NAME
        return account["ManagedAccountID"]

    def delete_managed_account(self, account_id):
        """Delete a managed account."""
        self.request("DELETE", f"/ManagedAccounts/{account_id}", expected=(200, 204, 404))

    # Whole set -------------------------------------------------------------------------------------------------

    DELETERS = {
        "secret": "delete_secret",
        "folder": "delete_folder",
        "safe": "delete_safe",
        "account": "delete_managed_account",
        "system": "delete_managed_system",
        "asset": "delete_asset",
    }

    def setup(self):
        """Create the planned fixtures; if any step fails, delete what was already created and re-raise."""
        try:
            if self.creates_secrets_safe:
                # Safe first, then the fixture folder inside it, then the secret; teardown runs in reverse.
                self.create_text_secret(self.create_folder(self.create_safe()))
            if self.creates_managed_account:
                if FIXTURE_EXISTING_SYSTEM_NAME:
                    system_id = self.find_managed_system(FIXTURE_EXISTING_SYSTEM_NAME)
                else:
                    system_id = self.create_managed_system(self.create_asset())
                self.create_managed_account(system_id)
        except Exception:
            self.teardown()
            raise
        finally:
            self.disconnect()

    def teardown(self):
        """Delete everything created, newest first. Every delete is attempted; failures are raised together."""
        errors = []
        try:
            while self.created:
                kind, object_id = self.created.pop()
                try:
                    getattr(self, self.DELETERS[kind])(object_id)
                except Exception as err:  # noqa: BLE001  pylint: disable=broad-exception-caught
                    errors.append(f"{kind} {object_id}: {err}")
        finally:
            self.disconnect()
        if errors:
            raise RuntimeError("BeyondTrust fixture teardown left objects behind:\n  " + "\n  ".join(errors))


FIXTURES = BeyondTrustFixtures(SETTINGS)


def setUpModule():  # pylint: disable=invalid-name
    """Create the fixtures once, before any test, and point the tests' inputs at them."""
    if not (FIXTURES.creates_secrets_safe or FIXTURES.creates_managed_account):
        return
    FIXTURES.setup()
    # The test classes read these module variables at run time, so replacing them here is enough.
    globals().update(FIXTURES.values)


def tearDownModule():  # pylint: disable=invalid-name
    """Delete the fixtures once, after every test has run."""
    FIXTURES.teardown()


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
# Managed accounts
# --------------------------------------------------------------------------------------------------------------


DURATION_MINUTES = "1"


@requires(
    (SYSTEM_NAME and ACCOUNT_NAME) or FIXTURES.creates_managed_account,
    "Set BEYONDTRUST_SYSTEM_NAME and BEYONDTRUST_ACCOUNT_NAME.",
)
class ManagedAccountIntegrationTests(BeyondTrustIntegrationTestCase):
    """Read-only tests for the Managed Account provider."""

    provider = ManagedAccountProvider

    def secret(self, **overrides):
        """A managed-account secret, with optional parameter overrides."""
        parameters = {
            "system_name": SYSTEM_NAME,
            "account_name": ACCOUNT_NAME,
            "duration_minutes": DURATION_MINUTES,
            "reason": REASON,
        }
        parameters.update(overrides)
        return self.make_secret(**parameters)

    def test_get_value_for_secret_returns_credential(self):
        """A read returns the account's credential."""
        self.assertIsCredential(self.provider.get_value_for_secret(self.secret()))

    def test_repeated_reads_reuse_the_open_request(self):
        """A second read while a request is open is not refused with a 4091 conflict, and returns the same password."""
        secret = self.secret()
        first = self.provider.get_value_for_secret(secret)
        second = self.provider.get_value_for_secret(secret)
        self.assertIsCredential(second)
        self.assertSameCredential(first, second, "password changed between two reads")

    def test_names_match_case_insensitively(self):
        """System and account names that differ only by case still resolve to the account."""
        secret = self.secret(system_name=SYSTEM_NAME.swapcase(), account_name=ACCOUNT_NAME.swapcase())
        self.assertIsCredential(self.provider.get_value_for_secret(secret))

    def test_unknown_account_is_reported_as_not_found(self):
        """An account that does not exist is reported as not found, not as a connection or auth failure."""
        with self.assertRaises(exceptions.SecretProviderError) as err:
            self.provider.get_value_for_secret(self.secret(account_name="MISSING"))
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
# Secrets Safe
# --------------------------------------------------------------------------------------------------------------


@requires(
    (FOLDER_PATH and TITLE) or FIXTURES.creates_secrets_safe,
    "Set BEYONDTRUST_FOLDER_PATH and BEYONDTRUST_TITLE.",
)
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


@requires(
    SECRET_ID or FIXTURES.creates_secrets_safe,
    "Set BEYONDTRUST_SECRET_ID.",
)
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
