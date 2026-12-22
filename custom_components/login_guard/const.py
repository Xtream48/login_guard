"""Constantes pour l'intégration Login Guard."""

DOMAIN = "login_guard"

CONF_NOTIFY_SERVICE = "notify_service"
CONF_POLL_INTERVAL = "poll_interval"
CONF_GEOLOCATE = "geolocate"

DEFAULT_NOTIFY_SERVICE = ""
DEFAULT_POLL_INTERVAL = 30
DEFAULT_GEOLOCATE = True

STORAGE_VERSION = 1
STORAGE_KEY = DOMAIN

EVENT_LOGIN_ATTEMPT = "login_attempt"
EVENT_MOBILE_ACTION = "mobile_app_notification_action"
EVENT_HTML5_ACTION = "html5_notification.clicked"

ACTION_TRUST = f"{DOMAIN}_trust"
ACTION_BLOCK = f"{DOMAIN}_block"

SERVICE_MARK_TRUSTED = "mark_trusted"
SERVICE_BLOCK_IP = "block_ip"
SERVICE_UNBLOCK_IP = "unblock_ip"

ATTR_IP = "ip"

FAIL_ALERT_COOLDOWN = 900  # secondes entre deux alertes pour la même IP en échec
WEBHOOK_EXPIRY = 86400  # secondes de validité des liens d'approbation/blocage par webhook
