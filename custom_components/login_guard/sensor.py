"""Entités Login Guard."""
from __future__ import annotations

from datetime import timedelta

import homeassistant.components.http.ban as ha_ban
from homeassistant.components.sensor import SensorEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant

from .const import DOMAIN

SCAN_INTERVAL = timedelta(seconds=5)


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry, async_add_entities):
    runtime = hass.data[DOMAIN][entry.entry_id]
    async_add_entities(
        [
            LoginGuardLastAlertSensor(entry, runtime),
            LoginGuardBlockedIpsSensor(entry, runtime, hass),
            LoginGuardListSensor(entry, runtime, "trusted_ips", "IPs de confiance", "mdi:shield-check"),
        ]
    )


class _BaseLoginGuardSensor(SensorEntity):
    _attr_should_poll = True

    def __init__(self, entry: ConfigEntry, runtime: dict):
        self._entry = entry
        self._runtime = runtime

    async def async_update(self) -> None:
        """Les données sont déjà en mémoire (hass.data) ; le polling sert
        seulement à rafraîchir l'état affiché, sans I/O."""

    @property
    def device_info(self):
        return {
            "identifiers": {(DOMAIN, self._entry.entry_id)},
            "name": "Login Guard",
            "manufacturer": "Maison",
            "model": "Alerte de connexion HA",
        }


class LoginGuardLastAlertSensor(_BaseLoginGuardSensor):
    _attr_name = "Login Guard - dernière alerte"
    _attr_icon = "mdi:shield-key"

    def __init__(self, entry, runtime):
        super().__init__(entry, runtime)
        self._attr_unique_id = f"{entry.entry_id}_last_alert"

    @property
    def native_value(self):
        last = self._runtime["data"].get("last_alert")
        if not last:
            return "Aucune"
        return last.get("ip")

    @property
    def extra_state_attributes(self):
        return self._runtime["data"].get("last_alert") or {}


class LoginGuardBlockedIpsSensor(_BaseLoginGuardSensor):
    """Reflète la vraie liste de bannissement native de HA (ip_bans.yaml),
    qu'une IP y ait été ajoutée via le bouton Bloquer ou automatiquement
    par HA après plusieurs échecs de connexion."""

    _attr_name = "Login Guard - IPs bloquées"
    _attr_icon = "mdi:lock-alert"
    _attr_native_unit_of_measurement = "IP"

    def __init__(self, entry, runtime, hass):
        super().__init__(entry, runtime)
        self._hass = hass
        self._attr_unique_id = f"{entry.entry_id}_blocked_ips"

    def _bans(self) -> list[str]:
        try:
            manager = self._hass.http.app[ha_ban.KEY_BAN_MANAGER]
            return sorted(str(ip) for ip in manager.ip_bans_lookup)
        except Exception:  # noqa: BLE001
            return []

    @property
    def native_value(self):
        return len(self._bans())

    @property
    def extra_state_attributes(self):
        return {"ips": self._bans()}


class LoginGuardListSensor(_BaseLoginGuardSensor):
    def __init__(self, entry, runtime, data_key: str, name: str, icon: str):
        super().__init__(entry, runtime)
        self._data_key = data_key
        self._attr_name = f"Login Guard - {name}"
        self._attr_icon = icon
        self._attr_unique_id = f"{entry.entry_id}_{data_key}"
        self._attr_native_unit_of_measurement = "IP"

    @property
    def native_value(self):
        return len(self._runtime["data"].get(self._data_key, []))

    @property
    def extra_state_attributes(self):
        return {"ips": self._runtime["data"].get(self._data_key, [])}
