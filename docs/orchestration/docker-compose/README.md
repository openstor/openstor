# Deploy OpenStor on Docker Compose

Docker Compose allows defining and running single host, multi-container Docker applications.

With Compose, you use a Compose file to configure OpenStor services. Then, using a single command, you can create and launch all the Distributed OpenStor instances from your configuration. Distributed OpenStor instances will be deployed in multiple containers on the same host. This is a great way to set up development, testing, and staging environments, based on Distributed OpenStor.

Set `OPENSTOR_ROOT_USER` and `OPENSTOR_ROOT_PASSWORD` explicitly before rendering
or deploying the example. Use your own credentials and pin a reviewed image tag
or digest for persistent deployments. The secrets-based Swarm example reads
`/run/secrets/access_key` and `/run/secrets/secret_key` through the `_FILE` variables.
These are example topologies; validate quorum and networking for your deployment.

## 1. Prerequisites

* Familiarity with [Docker Compose](https://docs.docker.com/compose/overview/).
* Docker installed on your machine. Download the relevant installer from [here](https://www.docker.com/community-edition#/download).

## 2. Run Distributed OpenStor on Docker Compose

To deploy Distributed OpenStor on Docker Compose, please download [docker-compose.yaml](https://github.com/openstor/openstor/blob/main/docs/orchestration/docker-compose/docker-compose.yaml?raw=true) and [nginx.conf](https://github.com/openstor/openstor/blob/main/docs/orchestration/docker-compose/nginx.conf?raw=true) to your current working directory. Note that Docker Compose pulls the OpenStor Docker image, so there is no need to explicitly download OpenStor binary. Then run one of the below commands

### GNU/Linux and macOS

```sh
docker-compose pull
docker-compose up
```

### Windows

```sh
docker-compose.exe pull
docker-compose.exe up
```

The example exposes the S3 endpoint at `http://127.0.0.1:9000`, with four OpenStor server instances behind Nginx. Verify access with [OpenStor CLI](https://github.com/openstor/openstor-cli#readme). Browser access uses the standalone [OpenStor Console](https://github.com/openstor/openstor-cli/blob/main/docs/console.md), not this S3 port. If your deployment separates Admin traffic with `--console-address`, preserve its proxy mapping and configure OpenStor CLI's actual S3/Admin URLs and independent CA settings.

### Notes

* By default the Docker Compose file uses the Docker image for latest OpenStor server release. You can change the image tag to pull a specific [OpenStor Docker image](https://hub.docker.com/r/openstor/openstor/).

* There are 4 openstor distributed instances created by default. You can add more OpenStor services (up to total 16) to your OpenStor Compose deployment. To add a service
  * Replicate a service definition and change the name of the new service appropriately.
  * Update the command section in each service.
  * Add a new OpenStor server instance to the upstream directive in the Nginx configuration file.

  Read more about distributed OpenStor [here](https://github.com/openstor/openstor/blob/main/docs/distributed/README.md).

### Explore Further
- [Overview of Docker Compose](https://docs.docker.com/compose/overview/)
- [OpenStor Docker Quickstart Guide](https://github.com/openstor/openstor#docker)
- [Deploy OpenStor on Docker Swarm](https://github.com/openstor/openstor/blob/main/docs/orchestration/docker-swarm/README.md)
- [OpenStor Erasure Code QuickStart Guide](https://github.com/openstor/openstor/blob/main/docs/erasure/README.md)
