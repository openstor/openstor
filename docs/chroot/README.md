# Deploy OpenStor on Chrooted Environment

Chroot allows user based namespace isolation on many standard Linux deployments.

## 1. Prerequisites
* Familiarity with [chroot](http://man7.org/linux/man-pages/man2/chroot.2.html)
* Chroot installed on your machine.

## 2. Install OpenStor in Chroot
```sh
mkdir -p /mnt/export/${USER}/bin
# Download and verify a reviewed OpenStor release for your platform first:
# https://github.com/openstor/openstor/releases
: "${OPENSTOR_BINARY:?Set the path to the verified OpenStor executable}"
install -m 0755 "$OPENSTOR_BINARY" "/mnt/export/${USER}/bin/openstor"
chmod +x /mnt/export/${USER}/bin/openstor
```

Bind your `proc` mount to the target chroot directory
```
sudo mount --bind /proc /mnt/export/${USER}/proc
```

## 3. Run Standalone OpenStor in Chroot
### GNU/Linux
```sh
sudo chroot --userspec username:group /mnt/export/${USER} /bin/openstor --config-dir=/.openstor server /data

Endpoint:  http://192.168.1.92:9000  http://65.19.167.92:9000
AccessKey: MVPSPBW4NP2CMV1W3TXD
SecretKey: X3RKxEeFOI8InuNWoPsbG+XEVoaJVCqbvxe+PTOa
...
...
```

The instance's S3 endpoint is `http://127.0.0.1:9000`. Verify access with [OpenStor CLI](https://github.com/openstor/openstor-cli#readme). For browser access, run the standalone [OpenStor Console](https://github.com/openstor/openstor-cli/blob/main/docs/console.md); the server does not provide a Web UI.

## Explore Further
- [OpenStor Erasure Code QuickStart Guide](https://github.com/openstor/openstor/blob/main/docs/erasure/README.md)
- [Use `openstor-cli` with OpenStor Server](https://github.com/openstor/openstor-cli#readme)
- [Use `aws-cli` with OpenStor Server](https://github.com/openstor/openstor/blob/main/docs/documentation.md)
- [Use `s3cmd` with OpenStor Server](https://github.com/openstor/openstor/blob/main/docs/documentation.md)
- [Use OpenStor SDK with OpenStor Server](https://github.com/openstor/openstor-sdk#readme)
