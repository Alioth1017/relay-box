# relay-box Monitoring Pack (Prometheus & Grafana)

Ready-to-use observability templates for the opt-in `/metrics` endpoint introduced in `v0.10.0`.

## 1. Enable `/metrics`

1. In Web Admin → **Global & Auth**, enable **Prometheus `/metrics`**.
2. Copy the Bearer token from the **Prometheus Metrics Token** card.

## 2. Prometheus Scrape Config

```yaml
scrape_configs:
  - job_name: "relay-box"
    metrics_path: "/metrics"
    scrape_interval: 30s
    authorization:
      type: Bearer
      credentials: "<YOUR_METRICS_TOKEN>"
    static_configs:
      - targets: ["127.0.0.1:20890"]

rule_files:
  - "/etc/prometheus/rules/prometheus-alerts.yml"
```

> If Admin HTTPS is enabled, set `scheme: https` and use your certificate domain as the target.

## 3. Alert Rules & Grafana Dashboard

- **`prometheus-alerts.yml`**: Ready-to-load alerting rules (`RelayBoxDown`, `RelayBoxSyncFailed`, `RelayBoxRegionFailoverDegraded`, `RelayBoxTlsCertExpiringSoon`, `RelayBoxTlsCertCritical`, `RelayBoxSubscriptionQuotaHigh`).
- **`grafana-dashboard.json`**: Import directly in Grafana (**Dashboards → New → Import → Upload JSON file**) and select your Prometheus datasource.
