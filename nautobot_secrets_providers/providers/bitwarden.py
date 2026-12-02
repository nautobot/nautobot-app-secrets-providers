"""Bitwarden Secrets Manager Secrets Provider for Nautobot."""

from django import forms
from django.conf import settings
from nautobot.core.forms import BootstrapMixin
from nautobot.extras.secrets import SecretsProvider, exceptions

try:
    from bitwarden_sdk import BitwardenClient, DeviceType, client_settings_from_dict
except ImportError:
    BitwardenClient = None
    DeviceType = None
    client_settings_from_dict = None


__all__ = ("BitwardenSecretsProvider",)

REQUIRED_SETTINGS = (
    ("api_url", "an API URL"),
    ("identity_url", "an Identity URL"),
    ("token", "an access token"),
    ("org_id", "an organization ID"),
)


class BitwardenSecretsProvider(SecretsProvider):
    """A secrets provider for Bitwarden Secrets Manager."""

    slug = "bitwarden-secrets-manager"  # type: ignore
    name = "Bitwarden Secrets Manager"  # type: ignore
    is_available = BitwardenClient is not None

    class ParametersForm(BootstrapMixin, forms.Form):
        """Required parameters for Bitwarden Secrets Manager."""

        secret_name = forms.CharField(
            label="Secret Name",
            required=False,
            help_text="The name of the secret in the Bitwarden Secrets Manager. Ignored if a Secret ID is set.",
        )
        secret_id = forms.UUIDField(
            label="Secret ID",
            required=False,
            help_text="The UUID of the secret in Bitwarden Secrets Manager. This is the fastest way to look up a secret.",
        )

        def clean(self):
            """Require a secret name or a secret ID."""
            cleaned_data = super().clean()
            if not cleaned_data.get("secret_name") and not cleaned_data.get("secret_id"):
                raise forms.ValidationError("Either a Secret Name or a Secret ID is required.")
            return cleaned_data

    @classmethod
    def retrieve_plugin_settings(cls, secret):
        """Retrieve the configuration from settings.

        Args:
            secret (Secret): Nautobot Secret object.
        """
        try:
            plugin_settings = settings.PLUGINS_CONFIG["nautobot_secrets_providers"]["bitwarden_secrets_manager"]
        except KeyError as err:
            raise exceptions.SecretParametersError(secret, cls, "Bitwarden is not configured") from err

        # Validate settings before returning
        cls.validate_settings(plugin_settings, secret)
        return plugin_settings

    @classmethod
    def validate_settings(cls, plugin_settings, secret):
        """Validate the Bitwarden settings.

        Args:
            plugin_settings (dict): Plugin configuration settings.
            secret (Secret): Nautobot Secret object.
        """
        if not plugin_settings:
            raise exceptions.SecretParametersError(secret, cls, "Bitwarden is not configured")

        for key, label in REQUIRED_SETTINGS:
            if not plugin_settings.get(key):
                raise exceptions.SecretParametersError(secret, cls, f"Bitwarden configuration is missing {label}")

    @classmethod
    def get_client(cls, secret, plugin_settings):
        """Create a Bitwarden SDK client and authenticate with the configured access token.

        Args:
            secret (Secret): Nautobot Secret object.
            plugin_settings (dict): Plugin configuration settings.

        Returns:
            client (BitwardenClient): Authenticated SDK client.
        """
        client = BitwardenClient(  # type: ignore
            client_settings_from_dict(
                {
                    "apiUrl": plugin_settings["api_url"],
                    "deviceType": DeviceType.SDK,
                    "identityUrl": plugin_settings["identity_url"],
                    "userAgent": "Python",
                }
            )
        )
        try:
            client.auth().login_access_token(plugin_settings["token"])
        # The Bitwarden SDK raises a bare `Exception` for all failures.
        except Exception as err:  # pylint: disable=broad-exception-caught
            raise exceptions.SecretProviderError(
                secret, cls, f"Unable to authenticate to Bitwarden with the configured access token: {err}"
            ) from err
        return client

    @classmethod
    def get_value_by_id(cls, secret, client, secret_id):
        """Retrieve secret from Bitwarden by ID.

        Args:
            secret (Secret): Nautobot Secret object.
            client (BitwardenClient): SDK client.
            secret_id (uuid): UUID of secret in Bitwarden.

        Returns:
            secret_value (str): Value of secret stored in Bitwarden.
        """
        try:
            secret_retrieved = client.secrets().get(str(secret_id))
        # The Bitwarden SDK raises a bare `Exception` for all failures.
        except Exception as err:  # pylint: disable=broad-exception-caught
            raise exceptions.SecretValueNotFoundError(
                secret,
                cls,
                f"Error retrieving secret from Bitwarden with ID {secret_id}. "
                f"Verify URLs configured and token permissions. Bitwarden error: {err}",
            ) from err
        return secret_retrieved.data.value

    @classmethod
    def get_value_by_name(cls, secret, client, secret_name, org_id):
        """Retrieve secret from Bitwarden by name.

        Args:
            secret (Secret): Nautobot Secret object.
            client (BitwardenClient): SDK client.
            secret_name (str): Name of secret in Bitwarden.
            org_id (str): UUID for Organization in Bitwarden.

        Returns:
            secret_value (str): Value of secret stored in Bitwarden.
        """
        try:
            # The Bitwarden SDK can only retrieve a secret by its ID, so list the identifiers (ID and name, no
            # values) of all secrets that the access token can view and find the ID for the given name.
            all_secrets = client.secrets().list(org_id)
        # The Bitwarden SDK raises a bare `Exception` for all failures.
        except Exception as err:  # pylint: disable=broad-exception-caught
            raise exceptions.SecretProviderError(
                secret,
                cls,
                "Unable to list secrets in Bitwarden. "
                f"Verify Bitwarden settings and token permissions. Bitwarden error: {err}",
            ) from err

        matches = [identifier.id for identifier in all_secrets.data.data if identifier.key == secret_name]
        if not matches:
            raise exceptions.SecretValueNotFoundError(
                secret,
                cls,
                f"Unable to find secret '{secret_name}' in Bitwarden. Verify secret exists, token permissions, "
                "and the provided secret name exactly matches the configured name.",
            )
        if len(matches) > 1:
            raise exceptions.SecretValueNotFoundError(
                secret,
                cls,
                f"Multiple secrets found with identical name '{secret_name}'. "
                "Bitwarden secret names should be unique, or use the Secret ID instead.",
            )
        return cls.get_value_by_id(secret, client, matches[0])

    @classmethod
    def get_value_for_secret(cls, secret, obj=None, **kwargs):
        """Get the value for a secret from Bitwarden.

        Returns:
            secret_value (str): Secret value retrieved from Bitwarden
        """
        parameters = secret.rendered_parameters(obj=obj)
        secret_name = parameters.get("secret_name")
        secret_id = parameters.get("secret_id")
        if not secret_name and not secret_id:
            raise exceptions.SecretParametersError(
                secret, cls, "Either secret name or ID must be configured in Nautobot."
            )

        plugin_settings = cls.retrieve_plugin_settings(secret)
        client = cls.get_client(secret, plugin_settings)

        if secret_id:
            return cls.get_value_by_id(secret, client, secret_id)
        return cls.get_value_by_name(secret, client, secret_name, plugin_settings["org_id"])
