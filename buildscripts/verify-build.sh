#!/bin/bash
#
# Verify a locally built OpenStor binary with a startup and S3 round-trip smoke test.
set -euo pipefail

if [ ! -x "$PWD/openstor" ]; then
    echo "openstor executable binary not found in current directory"
    exit 1
fi

go run buildscripts/verify-s3-startup.go "$PWD/openstor"
