# Pi-hole Prometheus Exporter

A small Prometheus exporter for [Pi-hole](https://pi-hole.net/), written in Go and packaged as a container image. One exporter can cover several Pi-holes. It reads the REST API of Pi-hole 6 or newer; Pi-hole 5 is not supported.

## Quick start

```bash
docker run -d --name pihole-exporter -p 9617:9617 --read-only --cap-drop ALL \
  -e PIHOLE_URL=http://192.168.1.2 -e PIHOLE_PASSWORD='your password' \
  ghcr.io/itefix/prometheus-pihole-exporter:latest
curl http://localhost:9617/metrics
```

`PIHOLE_URL` is the address of the web interface, without `/admin`. The password is the web interface password or, better, an [application password](https://docs.pi-hole.net/api/auth/) (Settings > Web interface / API, expert mode). A Pi-hole without a password needs none here.

## Several Pi-holes

List the names in `PIHOLE_INSTANCES` and configure each one with `PIHOLE_<NAME>_*` variables. The name is upper-cased in the variable and `-` becomes `_`. It is also the value of the `pihole` label.

```bash
PIHOLE_INSTANCES=home,office-1
PIHOLE_HOME_URL=http://192.168.1.2
PIHOLE_HOME_PASSWORD=...
PIHOLE_OFFICE_1_URL=https://pihole.office.example
PIHOLE_OFFICE_1_PASSWORD_FILE=/run/secrets/office
```

[compose.yaml](compose.yaml) is a ready example. The Pi-holes are read in parallel, and one that fails is reported as `pihole_up 0` without affecting the others.

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `PIHOLE_URL` | | Address of a single Pi-hole |
| `PIHOLE_PASSWORD` | | Its password |
| `PIHOLE_PASSWORD_FILE` | | File holding the password, readable by UID `65532` |
| `PIHOLE_NAME` | host:port of the URL | Value of the `pihole` label |
| `PIHOLE_INSTANCES` | | Comma-separated names, instead of `PIHOLE_URL` |
| `PIHOLE_TLS_SKIP_VERIFY` | `false` | Accept any certificate, such as Pi-hole's self-signed one. Also `PIHOLE_<NAME>_TLS_SKIP_VERIFY` |
| `TOP_ITEMS` | `0` (off) | Number of top domains, blocked domains and clients to export, up to 100 |
| `LISTEN_ADDRESS` | `0.0.0.0` | HTTP server bind address |
| `LISTEN_PORT` | `9617` | HTTP server port |
| `TIMEOUT` | `10` | Seconds to wait for the Pi-holes |

`TOP_ITEMS` stores domain names and client addresses in Prometheus, where they are kept as long as your other metrics and seen by everyone with access to them. Each new domain or client also adds a time series.

The container commands are `serve` (default), `collect` (print the metrics once), `healthcheck` and `version`.

## Metrics

Every Pi-hole metric has a `pihole` label.

Pi-hole reports query statistics over a moving 24 hour window. They are gauges (`_24h`), so do not use `rate()` on them. The `pihole_dns_*_total` metrics are real counters since FTL started.

| Metric | Description |
|--------|-------------|
| `pihole_up` | The API could be read |
| `pihole_scrape_duration_seconds` | Time spent reading it |
| `pihole_blocking_enabled`, `pihole_blocking_timer_seconds` | Blocking state, and time until it flips back |
| `pihole_queries_24h`, `pihole_queries_blocked_24h`, `pihole_queries_blocked_ratio` | Queries and blocked queries |
| `pihole_queries_forwarded_24h`, `pihole_queries_cached_24h`, `pihole_unique_domains_24h` | Forwarded, cached and unique domains |
| `pihole_query_frequency` | Recent queries per second |
| `pihole_queries_by_type_24h{type}`, `pihole_queries_by_status_24h{status}`, `pihole_replies_24h{reply}` | Breakdowns |
| `pihole_upstream_queries_24h{upstream,name}`, `pihole_upstream_response_seconds{upstream,name}` | Upstream servers |
| `pihole_dns_{forwarded,local_answered,stale_answered,auth_answered,unanswered}_total` | Queries since FTL started |
| `pihole_dns_cache_inserted_total`, `pihole_dns_cache_evicted_total` | Cache insertions and evictions |
| `pihole_clients_active`, `pihole_clients_seen`, `pihole_configured_clients` | Clients |
| `pihole_gravity_domains`, `pihole_gravity_last_update_timestamp_seconds` | Blocklist size and age |
| `pihole_adlists`, `pihole_groups`, `pihole_domain_rules{list,kind}` | Configuration |
| `pihole_diagnosis_messages` | Warnings under Pi-hole diagnosis |
| `pihole_ftl_uptime_seconds`, `pihole_ftl_cpu_ratio`, `pihole_ftl_memory_ratio` | FTL process |
| `pihole_info{core,web,ftl,docker}`, `pihole_update_available{component}` | Versions, when Pi-hole knows them |
| `pihole_top_domain_queries_24h{domain}`, `pihole_top_blocked_domain_queries_24h{domain}`, `pihole_top_client_queries_24h{client,name}` | With `TOP_ITEMS` |
| `pihole_exporter_build_info{version}` | Exporter version |

## Prometheus and Grafana

- [prometheus-config-example.yml](prometheus-config-example.yml): scrape configuration
- [prometheus-alerts.yml](prometheus-alerts.yml): alert rules
- [grafana-dashboard.json](grafana-dashboard.json): import under Dashboards > New > Import

![Grafana dashboard](pihole-dashboard.png)

## Sessions

The exporter logs in once per Pi-hole, reuses the session and logs out when stopped. Pi-hole limits concurrent sessions (`webserver.api.max_sessions`), so if other API clients use them all up, logins fail until one expires.

## Development

```bash
go test ./...
docker compose build
```

Pushing a version tag (such as `1.0.0`) builds the image and publishes it to `ghcr.io`.

## License

BSD 2-Clause, see [LICENSE](LICENSE).
