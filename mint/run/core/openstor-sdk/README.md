## `openstor-sdk` tests
This directory serves as the location for Mint tests using the OpenStor SDK.
The output binary remains named `openstor-sdk`; top level `mint.sh` calls `run.sh` to execute it.

## Installing the pinned harness
`mint/build/openstor-sdk/install.sh` reads the OpenStor SDK version from this directory's
`go.mod`, downloads that checksum-verified module, and builds its `functional_tests.go`
as `main.go`. Keep this independent module and its checksums in sync with the
functional program's imports. Installation disables parent Go workspaces, builds
with read-only dependencies and checks the binary's linked SDK version and origin.

## Adding new tests
New tests are added to [the OpenStor SDK functional program](https://github.com/openstor/openstor-sdk/blob/v8.0.0/functional_tests.go).
Publish an SDK version and update this module's pin/checksums to include them.

## Running tests manually
- Set environment variables `MINT_DATA_DIR`, `MINT_MODE`, `SERVER_ENDPOINT`, `ACCESS_KEY`, `SECRET_KEY`, `SERVER_REGION` and `ENABLE_HTTPS`
- Call `run.sh` with output log file and error log file. for example
```bash
export MINT_DATA_DIR=~/my-mint-dir
export MINT_MODE=core
export SERVER_ENDPOINT="127.0.0.1:9000"
export ACCESS_KEY="openstor-admin"
export SECRET_KEY="openstor-secret"
export ENABLE_HTTPS=0
export SERVER_REGION=us-east-1
./run.sh /tmp/output.log /tmp/error.log
```
