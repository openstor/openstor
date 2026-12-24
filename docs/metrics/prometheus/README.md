# How to monitor OpenStor server with Prometheus

[Prometheus](https://prometheus.io) is a cloud-native monitoring platform.

Prometheus offers a multi-dimensional data model with time series data identified by metric name and key/value pairs. The data collection happens via a pull model over HTTP/HTTPS.

OpenStor exports Prometheus compatible data by default as an authorized endpoint at `/openstor/v2/metrics/cluster`. Users looking to monitor their OpenStor instances can point Prometheus configuration to scrape data from this endpoint. This document explains how to setup Prometheus and configure it to scrape data from OpenStor servers.

**Table of Contents**

- [Prerequisites](#prerequisites)
    - [1. Download Prometheus](#1-download-prometheus)
    - [2. Configure authentication type for Prometheus metrics](#2-configure-authentication-type-for-prometheus-metrics)
    - [3. Configuring Prometheus](#3-configuring-prometheus)
        - [3.1 Authenticated Prometheus config](#31-authenticated-prometheus-config)
        - [3.2 Public Prometheus config](#32-public-prometheus-config)
    - [4. Update `scrape_configs` section in prometheus.yml](#4-update-scrape_configs-section-in-prometheusyml)
    - [5. Start Prometheus](#5-start-prometheus)
    - [6. Configure Grafana](#6-configure-grafana)
- [List of metrics exposed by OpenStor](#list-of-metrics-exposed-by-openstor)

## Prerequisites
To get started with OpenStor, refer [OpenStor QuickStart Document](https://github.com/openstor/openstor#quick-start).
Follow below steps to get started with OpenStor monitoring using Prometheus.

### 1. Download Prometheus

[Download the latest release](https://prometheus.io/download) of Prometheus for your platform, then extract it

```sh
tar xvfz prometheus-*.tar.gz
cd prometheus-*
```

Prometheus server is a single binary called `prometheus` (or `prometheus.exe` on Microsoft Windows). Run the binary and pass `--help` flag to see available options

```sh
./prometheus --help
usage: prometheus [<flags>]

The Prometheus monitoring server

. . .
```

Refer [Prometheus documentation](https://prometheus.io/docs/introduction/first_steps/) for more details.

### 2. Configure authentication type for Prometheus metrics

OpenStor supports two authentication modes for Prometheus either `jwt` or `public`, by default OpenStor runs in `jwt` mode. To allow public access without authentication for prometheus metrics set environment as follows.

```
export OPENSTOR_PROMETHEUS_AUTH_TYPE="public"
openstor server ~/test
```

### 3. Configuring Prometheus

#### 3.1 Authenticated Prometheus config

> If OpenStor is configured to expose metrics without authentication, you don't need to use `openstor-cli` to generate prometheus config. You can skip reading further and move to 3.2 section.

The Prometheus endpoint in OpenStor requires authentication by default. Prometheus supports a bearer token approach to authenticate prometheus scrape requests, override the default Prometheus config with the one generated using openstor-cli. To generate a Prometheus config for an alias, use [openstor-cli](https://github.com/openstor/openstor-cli#readme) as follows `openstor-cli admin prometheus generate <alias>`.

The command will generate the `scrape_configs` section of the prometheus.yml as follows:

```yaml
scrape_configs:
- job_name: openstor-job
  bearer_token: <secret>
  metrics_path: /openstor/v2/metrics/cluster
  scheme: http
  static_configs:
  - targets: ['localhost:9000']
```

#### 3.2 Public Prometheus config

If Prometheus endpoint authentication type is set to `public`. Following prometheus config is sufficient to start scraping metrics data from OpenStor.
This can be collected from any server once per collection.

##### Cluster
```yaml
scrape_configs:
- job_name: openstor-job
  metrics_path: /openstor/v2/metrics/cluster
  scheme: http
  static_configs:
  - targets: ['localhost:9000']
```

##### Node (optional)
Optionally you can also collect per node metrics. This needs to be done on a per server instance.
```yaml
scrape_configs:
- job_name: openstor-job
  metrics_path: /openstor/v2/metrics/node
  scheme: http
  static_configs:
  - targets: ['localhost:9000']
```

### 4. Update `scrape_configs` section in prometheus.yml

To authorize every scrape request, copy and paste the generated `scrape_configs` section in the prometheus.yml and restart the Prometheus service.

### 5. Start Prometheus

Start (or) Restart Prometheus service by running

```sh
./prometheus --config.file=prometheus.yml
```

Here `prometheus.yml` is the name of configuration file. You can now see OpenStor metrics in Prometheus dashboard. By default Prometheus dashboard is accessible at `http://localhost:9090`.

### 6. Configure Grafana

After Prometheus is configured, you can use Grafana to visualize OpenStor metrics.
Refer the [document here to setup Grafana with OpenStor prometheus metrics](https://github.com/openstor/openstor/blob/main/docs/metrics/prometheus/grafana/README.md).

## List of metrics exposed by OpenStor

OpenStor server exposes the following metrics on `/openstor/v2/metrics/cluster` endpoint. All of these can be accessed via Prometheus dashboard. A sample list of exposed metrics along with their definition is available from your own configured server:

```sh
: "${OPENSTOR_ENDPOINT:?Set your OpenStor base URL}"
curl "${OPENSTOR_ENDPOINT%/}/openstor/v2/metrics/cluster"
```

### List of metrics reported

[The list of metrics reported can be here](https://github.com/openstor/openstor/blob/main/docs/metrics/prometheus/list.md)
