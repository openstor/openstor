## OpenStor Monitoring Guide

OpenStor server exposes monitoring data over endpoints. Monitoring tools can pick the data from these endpoints. This document lists the monitoring endpoints and relevant documentation.

### Healthcheck Probe

OpenStor server has two healthcheck related un-authenticated endpoints, a liveness probe to indicate if server is responding, cluster probe to check if server can be taken down for maintenance.

- Liveness probe available at `/openstor/health/live`
- Cluster probe available at `/openstor/health/cluster`

Read more on how to use these endpoints in [OpenStor healthcheck guide](https://github.com/openstor/openstor/blob/main/docs/metrics/healthcheck/README.md).

### Prometheus Probe

OpenStor allows reading metrics for the entire cluster from any single node. This allows for metrics collection for a OpenStor instance across all servers. Thus, metrics collection for instances behind a load balancer can be done without any knowledge of the individual node addresses. The cluster wide metrics can be read at
`<Address for OpenStor Service>/openstor/v2/metrics/cluster`.

The additional node specific metrics which include additional go metrics or process metrics are exposed at
`<Address for OpenStor Node>/openstor/v2/metrics/node`.

To use this endpoint, setup Prometheus to scrape data from this endpoint. Read more on how to configure and use Prometheus to monitor OpenStor server in [How to monitor OpenStor server with Prometheus](https://github.com/openstor/openstor/blob/main/docs/metrics/prometheus/README.md).

**Deprecated metrics monitoring**

- Prometheus' data available at `/openstor/prometheus/metrics` is deprecated

