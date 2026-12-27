# Deployment Templates

Ready-to-use templates for popular self-hosting panels and NAS platforms.

| Platform | Template |
| --- | --- |
| **1Panel** | [1panel/docker-compose.yml](1panel/docker-compose.yml) |
| **CasaOS** | [casaos/docker-compose.yml](casaos/docker-compose.yml) |
| **Synology Container Manager** | [synology/docker-compose.yml](synology/docker-compose.yml) |
| **Unraid Community Apps** | [unraid/relay-box.xml](unraid/relay-box.xml) |
| **Prometheus & Grafana** | [monitoring/README.md](monitoring/README.md) |

> **Security note**: By default, `ADMIN_BIND_IP` and `LAN_BIND_IP` bind to `127.0.0.1`. Only widen them when running behind a trusted LAN, VPN, or HTTPS reverse proxy. If you expose the Web Admin console via a reverse proxy hostname, set `ADMIN_ALLOWED_HOSTS` to that hostname.
