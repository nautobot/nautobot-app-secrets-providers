"""Unit tests for the Bitwarden Secrets Provider."""

from types import SimpleNamespace
from unittest.mock import patch

from nautobot.extras.models import Secret
from nautobot.extras.secrets import exceptions

from nautobot_secrets_providers.providers import BitwardenSecretsProvider
from nautobot_secrets_providers.tests.test_providers import SecretsProviderTestCase

ORG_ID = "8a3cb2bd-8130-5dd8-b0cf-7aa2abe6ded1"
TOKEN = "8a3cb2bd-8130-5dd8-b0cf-7aa2abe6ded2"  # noqa: S105
SECRET_ID = "8a3cb2bd-8130-5dd8-b0cf-7aa2abe6ded3"
OTHER_SECRET_ID = "8a3cb2bd-8130-5dd8-b0cf-7aa2abe6ded4"


class FakeBitwarden:
    """In-memory stand-in for the Bitwarden Secrets Manager behind the SDK client."""

    def __init__(self):
        self.secrets = [(SECRET_ID, "example", "world")]
        self.login_error = None
        self.list_error = None

    def get(self, secret_id):
        """Mimic `SecretsClient.get`, which raises a bare `Exception` when the request fails."""
        for identifier, _, value in self.secrets:
            if identifier == secret_id:
                return SimpleNamespace(data=SimpleNamespace(value=value))
        raise Exception("404 Not Found")  # pylint: disable=broad-exception-raised

    def list(self, _org_id):
        """Mimic `SecretsClient.list`, which returns identifiers only."""
        if self.list_error:
            raise Exception(self.list_error)  # pylint: disable=broad-exception-raised
        identifiers = [SimpleNamespace(id=identifier, key=name) for identifier, name, _ in self.secrets]
        return SimpleNamespace(data=SimpleNamespace(data=identifiers))

    def login_access_token(self, _token):
        """Mimic `AuthClient.login_access_token`."""
        if self.login_error:
            raise Exception(self.login_error)  # pylint: disable=broad-exception-raised


class BitwardenSecretsProviderTestCase(SecretsProviderTestCase):
    """Tests for BitwardenSecretsProvider."""

    provider = BitwardenSecretsProvider

    def setUp(self):
        super().setUp()

        self.secret_by_name = Secret.objects.create(
            name="hello-bitwarden-name",
            provider=self.provider.slug,
            parameters={"secret_name": "example", "secret_id": ""},
        )
        self.secret_by_id = Secret.objects.create(
            name="hello-bitwarden-id",
            provider=self.provider.slug,
            parameters={"secret_name": "", "secret_id": SECRET_ID},
        )

        self.bitwarden_settings = {
            "api_url": "https://api.bitwarden.example",
            "identity_url": "https://identity.bitwarden.example",
            "org_id": ORG_ID,
            "token": TOKEN,
        }
        self.plugin_config = {"nautobot_secrets_providers": {"bitwarden_secrets_manager": self.bitwarden_settings}}

        self.bitwarden = FakeBitwarden()
        client_patcher = patch("nautobot_secrets_providers.providers.bitwarden.BitwardenClient")
        client = client_patcher.start().return_value
        self.addCleanup(client_patcher.stop)
        self.secrets_client = client.secrets.return_value
        self.secrets_client.get.side_effect = self.bitwarden.get
        self.secrets_client.list.side_effect = self.bitwarden.list
        self.auth_client = client.auth.return_value
        self.auth_client.login_access_token.side_effect = self.bitwarden.login_access_token

    def get_value(self, secret):
        """Retrieve the value of the secret with the Bitwarden settings applied."""
        with self.settings(PLUGINS_CONFIG=self.plugin_config):
            return self.provider.get_value_for_secret(secret)

    def test_retrieve_by_id(self):
        """A secret with a secret ID is retrieved without listing the secrets."""
        self.assertEqual(self.get_value(self.secret_by_id), "world")
        self.secrets_client.list.assert_not_called()

    def test_retrieve_by_name(self):
        """A secret with only a secret name is resolved to its ID and retrieved."""
        self.assertEqual(self.get_value(self.secret_by_name), "world")

    def test_retrieve_prefers_id_over_name(self):
        """The secret ID is used when both a secret name and a secret ID are set."""
        self.bitwarden.secrets.append((OTHER_SECRET_ID, "other", "other-value"))
        secret = Secret.objects.create(
            name="hello-bitwarden-both",
            provider=self.provider.slug,
            parameters={"secret_name": "example", "secret_id": OTHER_SECRET_ID},
        )
        self.assertEqual(self.get_value(secret), "other-value")

    def test_retrieve_without_name_or_id(self):
        """A secret with neither a secret name nor a secret ID is rejected."""
        secret = Secret.objects.create(
            name="hello-bitwarden-empty",
            provider=self.provider.slug,
            parameters={"secret_name": "", "secret_id": ""},
        )
        with self.assertRaises(exceptions.SecretParametersError):
            self.get_value(secret)

    def test_retrieve_by_id_not_found(self):
        """The Bitwarden error is reported when the secret ID cannot be retrieved."""
        self.bitwarden.secrets.clear()
        with self.assertRaises(exceptions.SecretValueNotFoundError) as err:
            self.get_value(self.secret_by_id)
        self.assertIn("404 Not Found", str(err.exception))

    def test_retrieve_by_name_not_found(self):
        """A secret name that does not exist in Bitwarden is reported as not found."""
        self.bitwarden.secrets.clear()
        with self.assertRaises(exceptions.SecretValueNotFoundError) as err:
            self.get_value(self.secret_by_name)
        self.assertIn("Unable to find secret 'example'", str(err.exception))

    def test_retrieve_by_name_duplicate(self):
        """A secret name that matches more than one Bitwarden secret is rejected."""
        self.bitwarden.secrets.append((OTHER_SECRET_ID, "example", "other-value"))
        with self.assertRaises(exceptions.SecretValueNotFoundError) as err:
            self.get_value(self.secret_by_name)
        self.assertIn("Multiple secrets found", str(err.exception))

    def test_list_failure(self):
        """The Bitwarden error is reported when the secrets cannot be listed."""
        self.bitwarden.list_error = "403 Forbidden"
        with self.assertRaises(exceptions.SecretProviderError) as err:
            self.get_value(self.secret_by_name)
        self.assertIn("403 Forbidden", str(err.exception))

    def test_authentication_failure(self):
        """The Bitwarden error is reported when the access token is rejected."""
        self.bitwarden.login_error = "400 Bad Request: invalid_client"
        with self.assertRaises(exceptions.SecretProviderError) as err:
            self.get_value(self.secret_by_id)
        self.assertIn("invalid_client", str(err.exception))

    def test_valid_settings(self):
        with self.settings(PLUGINS_CONFIG=self.plugin_config):
            self.assertEqual(self.provider.retrieve_plugin_settings(self.secret_by_id), self.bitwarden_settings)

    def test_invalid_settings(self):
        """A required setting that is missing or empty is rejected."""
        for key in ("api_url", "identity_url", "org_id", "token"):
            for case, bitwarden_settings in (
                ("missing", {k: v for k, v in self.bitwarden_settings.items() if k != key}),
                ("empty", {**self.bitwarden_settings, key: None}),
            ):
                with self.subTest(key=key, case=case):
                    plugin_config = {"nautobot_secrets_providers": {"bitwarden_secrets_manager": bitwarden_settings}}
                    with self.settings(PLUGINS_CONFIG=plugin_config):
                        with self.assertRaises(exceptions.SecretParametersError):
                            self.provider.get_value_for_secret(self.secret_by_id)

    def test_settings_not_configured(self):
        with self.settings(PLUGINS_CONFIG={"nautobot_secrets_providers": {}}):
            with self.assertRaises(exceptions.SecretParametersError):
                self.provider.get_value_for_secret(self.secret_by_id)

    def test_parameters_form_requires_name_or_id(self):
        """The parameters form accepts a secret name or a secret ID and rejects neither."""
        cases = (
            ({"secret_name": "example"}, True),
            ({"secret_id": SECRET_ID}, True),
            ({}, False),
        )
        for data, valid in cases:
            with self.subTest(data=data):
                self.assertEqual(self.provider.ParametersForm(data).is_valid(), valid)
