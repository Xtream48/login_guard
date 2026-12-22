"""Géolocalisation d'IP (ip-api.com, gratuit, sans clé)."""
from __future__ import annotations

import ipaddress
import logging

from aiohttp import ClientTimeout
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

_LOGGER = logging.getLogger(__name__)

UNKNOWN = {"city": "Inconnu", "country": "", "region": "", "isp": ""}


def is_private_ip(ip: str) -> bool:
    """Retourne True si l'IP est locale/privée/invalide."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return addr.is_private or addr.is_loopback or addr.is_link_local


async def async_geolocate(hass: HomeAssistant, ip: str, cache: dict) -> dict:
    """Géolocalise une IP publique, avec cache mémoire simple."""
    if is_private_ip(ip):
        return {"city": "Réseau local", "country": "", "region": "", "isp": ""}

    if ip in cache:
        return cache[ip]

    session = async_get_clientsession(hass)
    try:
        async with session.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,message,country,city,regionName,isp,query"},
            timeout=ClientTimeout(total=5),
        ) as resp:
            data = await resp.json(content_type=None)
    except Exception as err:  # noqa: BLE001 - la géoloc ne doit jamais faire planter l'alerte
        _LOGGER.warning("Géolocalisation IP échouée pour %s: %s", ip, err)
        return UNKNOWN

    if data.get("status") != "success":
        cache[ip] = UNKNOWN
        return UNKNOWN

    result = {
        "city": data.get("city") or "",
        "country": data.get("country") or "",
        "region": data.get("regionName") or "",
        "isp": data.get("isp") or "",
    }
    cache[ip] = result
    return result
