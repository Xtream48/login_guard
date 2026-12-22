"""Config flow pour Login Guard."""
from __future__ import annotations

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.core import callback

from .const import (
    CONF_GEOLOCATE,
    CONF_NOTIFY_SERVICE,
    CONF_POLL_INTERVAL,
    DEFAULT_GEOLOCATE,
    DEFAULT_NOTIFY_SERVICE,
    DEFAULT_POLL_INTERVAL,
    DOMAIN,
)


def _schema(defaults: dict) -> vol.Schema:
    return vol.Schema(
        {
            vol.Required(
                CONF_NOTIFY_SERVICE, default=defaults.get(CONF_NOTIFY_SERVICE, DEFAULT_NOTIFY_SERVICE)
            ): str,
            vol.Required(
                CONF_POLL_INTERVAL, default=defaults.get(CONF_POLL_INTERVAL, DEFAULT_POLL_INTERVAL)
            ): vol.All(int, vol.Range(min=10, max=600)),
            vol.Required(
                CONF_GEOLOCATE, default=defaults.get(CONF_GEOLOCATE, DEFAULT_GEOLOCATE)
            ): bool,
        }
    )


class LoginGuardConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Flow de configuration (instance unique)."""

    VERSION = 1

    async def async_step_user(self, user_input=None):
        await self.async_set_unique_id(DOMAIN)
        self._abort_if_unique_id_configured()

        if user_input is not None:
            return self.async_create_entry(title="Login Guard", data=user_input)

        return self.async_show_form(step_id="user", data_schema=_schema({}))

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        return LoginGuardOptionsFlow(config_entry)


class LoginGuardOptionsFlow(config_entries.OptionsFlow):
    """Permet de changer le service de notification / l'intervalle après coup."""

    def __init__(self, config_entry):
        self._entry = config_entry

    async def async_step_init(self, user_input=None):
        if user_input is not None:
            return self.async_create_entry(title="", data=user_input)

        defaults = {**self._entry.data, **self._entry.options}
        return self.async_show_form(step_id="init", data_schema=_schema(defaults))
