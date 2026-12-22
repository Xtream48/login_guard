"""Login Guard : alerte de connexion HA avec géolocalisation IP, bouton confiance/blocage."""
from __future__ import annotations

import json
import logging
import secrets
import time
from datetime import timedelta
from ipaddress import ip_address
from pathlib import Path

import voluptuous as vol
import yaml
from aiohttp import web
import homeassistant.components.http.ban as ha_ban
from homeassistant.components.http import HomeAssistantView

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import Event, HomeAssistant, ServiceCall
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.event import async_call_later, async_track_time_interval
from homeassistant.helpers.network import NoURLAvailableError, get_url
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .const import (
    ACTION_BLOCK,
    ACTION_TRUST,
    ATTR_IP,
    CONF_GEOLOCATE,
    CONF_NOTIFY_SERVICE,
    CONF_POLL_INTERVAL,
    DEFAULT_GEOLOCATE,
    DEFAULT_NOTIFY_SERVICE,
    DEFAULT_POLL_INTERVAL,
    DOMAIN,
    EVENT_HTML5_ACTION,
    EVENT_LOGIN_ATTEMPT,
    EVENT_MOBILE_ACTION,
    FAIL_ALERT_COOLDOWN,
    SERVICE_BLOCK_IP,
    SERVICE_MARK_TRUSTED,
    SERVICE_UNBLOCK_IP,
    STORAGE_KEY,
    STORAGE_VERSION,
    WEBHOOK_EXPIRY,
)
from .geolocation import async_geolocate, is_private_ip

_LOGGER = logging.getLogger(__name__)

PLATFORMS = ["sensor"]

IP_SERVICE_SCHEMA = vol.Schema({vol.Required(ATTR_IP): cv.string})


class LoginGuardActionView(HomeAssistantView):
    """Lien à usage unique (ouvert depuis la notification persistante) qui
    exécute l'approbation/le blocage sans authentification HA préalable :
    le jeton aléatoire dans l'URL fait office de secret."""

    url = "/api/login_guard/action/{token}"
    name = "api:login_guard:action"
    requires_auth = False

    def __init__(self, hass: HomeAssistant) -> None:
        self._hass = hass

    @staticmethod
    def _page(body: str):
        return web.Response(
            text=f"<html><body style='font-family:sans-serif;padding:2em'><p>{body}</p></body></html>",
            content_type="text/html",
        )

    async def get(self, request, token):
        tokens_map = self._hass.data.get(DOMAIN, {}).get("_action_tokens", {})
        entry = tokens_map.pop(token, None)
        if entry is None:
            return self._page("Ce lien n'est plus valide (déjà utilisé ou expiré).")

        verb, pending_id, entry_id = entry
        runtime = self._hass.data.get(DOMAIN, {}).get(entry_id)
        if runtime is None:
            return self._page("Intégration Login Guard indisponible.")

        links = runtime["webhooks"].pop(pending_id, None)
        if links:
            for other_token in links["ids"]:
                tokens_map.pop(other_token, None)
            links["cancel_expiry"]()

        pending = runtime["pending"].pop(pending_id, None)
        if pending is None:
            return self._page("Ce lien n'est plus valide (déjà utilisé ou expiré).")

        if verb == ACTION_TRUST:
            await runtime["actions"]["trust"](pending["ip"])
            return self._page(f"IP {pending['ip']} approuvée ✅. Vous pouvez fermer cette page.")

        blocked = await runtime["actions"]["block"](pending["ip"])
        if not blocked:
            return self._page(
                f"IP {pending['ip']} refusée : adresse locale/privée/réservée, "
                "blocage ignoré par sécurité (risque de verrouillage)."
            )
        return self._page(f"IP {pending['ip']} bloquée 🚫. Vous pouvez fermer cette page.")


async def async_setup(hass: HomeAssistant, config: dict) -> bool:
    """Pas de configuration YAML : tout passe par le config flow."""
    return True


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    store: Store = Store(hass, STORAGE_VERSION, STORAGE_KEY)
    data = await store.async_load()
    if data is None:
        data = {
            "initialized": False,
            "trusted_ips": [],
            "blocked_ips": [],
            "sessions": {},
            "recent_fail_alerts": {},
            "last_alert": None,
        }

    hass.data.setdefault(DOMAIN, {})
    hass.data[DOMAIN].setdefault("_action_tokens", {})
    if not hass.data[DOMAIN].get("_action_view_registered"):
        hass.http.register_view(LoginGuardActionView(hass))
        hass.data[DOMAIN]["_action_view_registered"] = True

    hass.data[DOMAIN][entry.entry_id] = {
        "store": store,
        "data": data,
        "entry": entry,
        "pending": {},
        "geo_cache": {},
        "unsub": [],
        "webhooks": {},
    }
    runtime = hass.data[DOMAIN][entry.entry_id]

    async def _save() -> None:
        await store.async_save(data)

    def _opt(key, default):
        return entry.options.get(key, entry.data.get(key, default))

    # --- actions internes --------------------------------------------------
    async def _mark_trusted(ip: str) -> None:
        if ip not in data["trusted_ips"]:
            data["trusted_ips"].append(ip)
            await _save()
        _LOGGER.info("Login Guard: %s marquée comme IP de confiance", ip)

    async def _revoke_sessions_for_ip(ip: str) -> None:
        for token_id, info in list(data["sessions"].items()):
            if info.get("ip") != ip:
                continue
            token = hass.auth.async_get_refresh_token(token_id)
            if token is not None:
                hass.auth.async_remove_refresh_token(token)
                _LOGGER.info("Login Guard: session révoquée (token %s, ip %s)", token_id, ip)

    def _get_ban_manager():
        try:
            return hass.http.app[ha_ban.KEY_BAN_MANAGER]
        except Exception as err:  # noqa: BLE001
            _LOGGER.error("Login Guard: gestionnaire de bannissement HA introuvable: %s", err)
            return None

    def _rewrite_ip_bans_file(manager) -> None:
        content = {
            str(ban.ip_address): {"banned_at": ban.banned_at.isoformat()}
            for ban in manager.ip_bans_lookup.values()
        }
        with open(manager.path, "w", encoding="utf-8") as handle:
            if content:
                yaml.safe_dump(content, handle, default_flow_style=False, allow_unicode=True)

    async def _block_ip(ip: str) -> bool:
        if is_private_ip(ip):
            _LOGGER.warning(
                "Login Guard: refus de bloquer %s (IP locale/privée, risque de verrouillage)", ip
            )
            return False
        if ip not in data["blocked_ips"]:
            data["blocked_ips"].append(ip)
        if ip in data["trusted_ips"]:
            data["trusted_ips"].remove(ip)
        await _save()
        await _revoke_sessions_for_ip(ip)

        manager = _get_ban_manager()
        if manager is not None:
            try:
                await manager.async_add_ban(ip_address(ip))
            except Exception as err:  # noqa: BLE001
                _LOGGER.error("Login Guard: ajout au bannissement natif HA échoué pour %s: %s", ip, err)

        _LOGGER.warning("Login Guard: IP %s bloquée", ip)
        return True

    async def _unblock_ip(ip: str) -> None:
        if ip in data["blocked_ips"]:
            data["blocked_ips"].remove(ip)
            await _save()

        manager = _get_ban_manager()
        if manager is not None:
            try:
                addr = ip_address(ip)
                if addr in manager.ip_bans_lookup:
                    del manager.ip_bans_lookup[addr]
                    await hass.async_add_executor_job(_rewrite_ip_bans_file, manager)
            except Exception as err:  # noqa: BLE001
                _LOGGER.error("Login Guard: retrait du bannissement natif HA échoué pour %s: %s", ip, err)

    # --- services exposés ----------------------------------------------
    async def _svc_mark_trusted(call: ServiceCall) -> None:
        await _mark_trusted(call.data[ATTR_IP])

    async def _svc_block_ip(call: ServiceCall) -> None:
        await _block_ip(call.data[ATTR_IP])

    async def _svc_unblock_ip(call: ServiceCall) -> None:
        await _unblock_ip(call.data[ATTR_IP])

    hass.services.async_register(DOMAIN, SERVICE_MARK_TRUSTED, _svc_mark_trusted, schema=IP_SERVICE_SCHEMA)
    hass.services.async_register(DOMAIN, SERVICE_BLOCK_IP, _svc_block_ip, schema=IP_SERVICE_SCHEMA)
    hass.services.async_register(DOMAIN, SERVICE_UNBLOCK_IP, _svc_unblock_ip, schema=IP_SERVICE_SCHEMA)

    runtime["actions"] = {"trust": _mark_trusted, "block": _block_ip}

    # --- liens à usage unique (boutons cliquables dans la notif persistante) --
    def _action_base_url() -> str:
        """URL absolue requise : un lien relatif est intercepté par le routeur
        SPA du frontend HA sur PC (clic sans effet), contrairement au mobile."""
        for kwargs in ({"allow_internal": False, "prefer_external": True}, {}):
            try:
                return get_url(hass, **kwargs)
            except NoURLAvailableError:
                continue
        return ""

    def _invalidate_action_links(pending_id: str) -> None:
        tokens_map = hass.data[DOMAIN]["_action_tokens"]
        links = runtime["webhooks"].pop(pending_id, None)
        if not links:
            return
        for token in links["ids"]:
            tokens_map.pop(token, None)
        links["cancel_expiry"]()

    def _register_action_links(pending_id: str) -> tuple[str, str]:
        tokens_map = hass.data[DOMAIN]["_action_tokens"]
        trust_token = secrets.token_urlsafe(24)
        block_token = secrets.token_urlsafe(24)
        tokens_map[trust_token] = (ACTION_TRUST, pending_id, entry.entry_id)
        tokens_map[block_token] = (ACTION_BLOCK, pending_id, entry.entry_id)
        cancel_expiry = async_call_later(
            hass, WEBHOOK_EXPIRY, lambda _now: _invalidate_action_links(pending_id)
        )
        runtime["webhooks"][pending_id] = {"ids": [trust_token, block_token], "cancel_expiry": cancel_expiry}
        return trust_token, block_token

    # --- alerte (notification actionnable + persistante) ----------------
    async def _raise_alert(ip: str, *, user: str, client: str, success: bool, session_id: str | None) -> None:
        if success and ip in data["trusted_ips"]:
            return

        if _opt(CONF_GEOLOCATE, DEFAULT_GEOLOCATE):
            geo = await async_geolocate(hass, ip, runtime["geo_cache"])
        else:
            geo = {"city": "", "country": "", "region": "", "isp": ""}
        pending_id = f"{int(time.time())}_{ip.replace('.', '_').replace(':', '_')}"
        runtime["pending"][pending_id] = {"ip": ip, "session_id": session_id}

        statut = "Connexion réussie" if success else "Tentative de connexion échouée"
        lignes = [statut, f"IP : {ip}"]
        if geo.get("city"):
            lieu = geo["city"]
            if geo.get("country"):
                lieu = f"{lieu}, {geo['country']}"
            lignes.append(f"Lieu : {lieu}")
        if geo.get("isp"):
            lignes.append(f"FAI : {geo['isp']}")
        lignes.append(f"Utilisateur : {user}")
        lignes.append(f"Appareil : {client}")
        message = "\n".join(lignes)

        data["last_alert"] = {
            "ip": ip,
            "user": user,
            "client": client,
            "success": success,
            "city": geo["city"],
            "country": geo.get("country", ""),
            "isp": geo.get("isp", ""),
            "time": dt_util.utcnow().isoformat(),
        }
        await _save()

        notify_service = _opt(CONF_NOTIFY_SERVICE, DEFAULT_NOTIFY_SERVICE)
        actions = [
            {"action": f"{ACTION_TRUST}|{pending_id}", "title": "C'était moi"},
            {"action": f"{ACTION_BLOCK}|{pending_id}", "title": "Bloquer"},
        ]
        try:
            await hass.services.async_call(
                "notify",
                notify_service,
                {
                    "title": "🔐 Connexion Home Assistant",
                    "message": message,
                    "data": {"actions": actions, "push": {"interruption-level": "time-sensitive"}},
                },
                blocking=False,
            )
        except Exception as err:  # noqa: BLE001
            _LOGGER.warning("Login Guard: envoi de la notification échoué: %s", err)

        try:
            trust_token, block_token = _register_action_links(pending_id)
            base_url = _action_base_url()
            trust_link = f"{base_url}/api/login_guard/action/{trust_token}"
            block_link = f"{base_url}/api/login_guard/action/{block_token}"
            await hass.services.async_call(
                "persistent_notification",
                "create",
                {
                    "title": "🔐 Connexion Home Assistant",
                    "message": (
                        f"{message}\n\n"
                        f'<a href="{trust_link}" target="_blank" rel="noopener">✅ C\'était moi</a> · '
                        f'<a href="{block_link}" target="_blank" rel="noopener">🚫 Bloquer</a>\n\n'
                        f"(liens valables 24h ; sinon : `login_guard.mark_trusted` / "
                        f"`login_guard.block_ip` avec ip: {ip})"
                    ),
                    "notification_id": f"login_guard_{pending_id}",
                },
                blocking=False,
            )
        except Exception as err:  # noqa: BLE001
            _LOGGER.debug("Login Guard: persistent_notification échouée: %s", err)

    # --- écoute des boutons d'action (mobile_app / html5) ---------------
    async def _handle_action_event(event: Event) -> None:
        action = event.data.get("action")
        if not action or "|" not in action:
            return
        verb, pending_id = action.split("|", 1)
        pending = runtime["pending"].pop(pending_id, None)
        _invalidate_action_links(pending_id)
        if pending is None:
            return
        if verb == ACTION_TRUST:
            await _mark_trusted(pending["ip"])
        elif verb == ACTION_BLOCK:
            await _block_ip(pending["ip"])

    runtime["unsub"].append(hass.bus.async_listen(EVENT_MOBILE_ACTION, _handle_action_event))
    runtime["unsub"].append(hass.bus.async_listen(EVENT_HTML5_ACTION, _handle_action_event))

    # --- écoute best-effort des échecs de connexion (événement core) ----
    async def _handle_login_attempt(event: Event) -> None:
        payload = event.data
        _LOGGER.debug("Login Guard: événement login_attempt brut: %s", payload)
        ip = payload.get("ip") or payload.get("remote_address") or payload.get("remote_addr")
        success = payload.get("success")
        username = payload.get("username") or "?"
        if not ip or success is not False:
            return
        last = data["recent_fail_alerts"].get(ip, 0)
        now = time.time()
        if now - last < FAIL_ALERT_COOLDOWN:
            return
        data["recent_fail_alerts"][ip] = now
        await _save()
        await _raise_alert(ip, user=username, client="Tentative échouée", success=False, session_id=None)

    runtime["unsub"].append(hass.bus.async_listen(EVENT_LOGIN_ATTEMPT, _handle_login_attempt))

    # --- scrutation des sessions réussies (.storage/auth) ----------------
    def _read_sessions(config_path: str) -> list[dict]:
        auth_file = Path(config_path) / ".storage" / "auth"
        try:
            raw = json.loads(auth_file.read_text())["data"]
        except Exception as err:  # noqa: BLE001
            _LOGGER.warning("Login Guard: lecture de .storage/auth impossible: %s", err)
            return []
        users = {u["id"]: u["name"] for u in raw.get("users", [])}
        sessions = []
        for rt in raw.get("refresh_tokens", []):
            ip = rt.get("last_used_ip")
            last_used_at = rt.get("last_used_at")
            if not ip or not last_used_at:
                continue
            sessions.append(
                {
                    "id": rt["id"],
                    "user": users.get(rt.get("user_id"), rt.get("user_id")),
                    "client": rt.get("client_id") or "Inconnu",
                    "ip": ip,
                    "last_used_at": last_used_at,
                }
            )
        return sessions

    async def _poll_sessions(_now=None) -> None:
        sessions = await hass.async_add_executor_job(_read_sessions, hass.config.config_dir)
        first_run = not data["initialized"]
        changed = False
        for session in sessions:
            known = data["sessions"].get(session["id"])
            ip = session["ip"]
            is_new = known is None or known.get("ip") != ip
            data["sessions"][session["id"]] = {"ip": ip, "last_used_at": session["last_used_at"]}
            changed = True
            if first_run or not is_new:
                continue
            if is_private_ip(ip) or ip in data["trusted_ips"]:
                continue
            await _raise_alert(
                ip,
                user=session["user"],
                client=session["client"],
                success=True,
                session_id=session["id"],
            )
        if first_run:
            data["initialized"] = True
        if changed:
            await _save()

    await _poll_sessions()  # baseline au démarrage, sans spam

    poll_interval = _opt(CONF_POLL_INTERVAL, DEFAULT_POLL_INTERVAL)
    runtime["unsub"].append(
        async_track_time_interval(hass, _poll_sessions, timedelta(seconds=poll_interval))
    )

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    runtime = hass.data.get(DOMAIN, {}).pop(entry.entry_id, None)
    if runtime:
        for unsub in runtime["unsub"]:
            unsub()
        tokens_map = hass.data.get(DOMAIN, {}).get("_action_tokens", {})
        for pending_id, links in list(runtime["webhooks"].items()):
            for token in links["ids"]:
                tokens_map.pop(token, None)
            links["cancel_expiry"]()
    unloaded = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    hass.services.async_remove(DOMAIN, SERVICE_MARK_TRUSTED)
    hass.services.async_remove(DOMAIN, SERVICE_BLOCK_IP)
    hass.services.async_remove(DOMAIN, SERVICE_UNBLOCK_IP)
    return unloaded
