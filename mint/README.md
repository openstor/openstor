# OpenStor Mint functional tests

Mint is an optional integration test container for AWS S3 protocol compatibility against a local OpenStor server.

## Supported harnesses

- AWS CLI, AWS SDK for Go, Java, PHP, and Ruby
- s3cmd
- OpenStor SDK (`mint/run/core/openstor-sdk`)
- healthcheck, versioning, and security harnesses

The legacy OpenStor C#/Java/JS/Python clients and `openstor-cli` download harnesses are removed because they pull external legacy repositories or images.

## Usage

Start an OpenStor server, then run Mint with explicit credentials:

```sh
docker build -t openstor/mint . -f Dockerfile.mint
docker run --rm -e SERVER_ENDPOINT=127.0.0.1:9000 \
  -e ACCESS_KEY=openstor-admin -e SECRET_KEY=replace-with-secret \
  -e ENABLE_HTTPS=0 openstor/mint
```

Set `SERVER_ENDPOINT`, `ACCESS_KEY`, `SECRET_KEY`, and optional `SERVER_REGION`/`ENABLE_HTTPS`. Do not use production credentials.
