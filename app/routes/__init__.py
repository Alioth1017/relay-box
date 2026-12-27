"""Domain route mixins for the relay-box embedded Web Admin HTTP server."""

from app.routes.auth import AuthRoutesMixin
from app.routes.backup import BackupRoutesMixin
from app.routes.settings import SettingsRoutesMixin
from app.routes.subscriptions import SubscriptionRoutesMixin
from app.routes.telemetry import TelemetryRoutesMixin
from app.routes.tls import TlsRoutesMixin

__all__ = [
    "AuthRoutesMixin",
    "BackupRoutesMixin",
    "SettingsRoutesMixin",
    "SubscriptionRoutesMixin",
    "TelemetryRoutesMixin",
    "TlsRoutesMixin",
]
