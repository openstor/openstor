#!/usr/bin/env python3
import base64
import datetime
import hashlib
import http.client
import json
import os
import ssl
import sys
import urllib.parse
import uuid
import zlib

import boto3
import botocore
from botocore.config import Config
from botocore.exceptions import ClientError


def required_env(name):
    value = os.environ.get(name, "").strip()
    if not value:
        print(f"boto3: required environment variable {name} is missing", file=sys.stderr)
        sys.exit(2)
    return value


def client_version():
    return f"python-{sys.version.split()[0]} boto3@{boto3.__version__} botocore@{botocore.__version__}"


if "--version" in sys.argv:
    print(client_version())
    sys.exit(0)

ENV = {
    "endpoint": required_env("E2E_CLIENT_ENDPOINT").rstrip("/"),
    "access_key": required_env("E2E_CLIENT_ACCESS_KEY"),
    "secret_key": required_env("E2E_CLIENT_SECRET_KEY"),
    "region": required_env("E2E_CLIENT_REGION"),
    "topology": required_env("E2E_CLIENT_TOPOLOGY"),
    "suite": required_env("E2E_CLIENT_SUITE"),
    "prefix": required_env("E2E_CLIENT_PREFIX"),
    "results": required_env("E2E_CLIENT_RESULTS"),
    "cacert": os.environ.get("E2E_CLIENT_CACERT", ""),
    "server_commit": os.environ.get("E2E_SERVER_COMMIT", "unknown"),
}

config = Config(
    signature_version="s3v4",
    s3={"addressing_style": "path"},
    retries={"max_attempts": 3, "mode": "standard"},
)
client = boto3.client(
    "s3",
    endpoint_url=ENV["endpoint"],
    region_name=ENV["region"],
    aws_access_key_id=ENV["access_key"],
    aws_secret_access_key=ENV["secret_key"],
    verify=ENV["cacert"] or True,
    config=config,
)

RESULT = {
    "client": "boto3",
    "clientVersion": client_version(),
    "serverCommit": ENV["server_commit"],
    "endpoint": ENV["endpoint"],
    "topology": ENV["topology"],
    "suite": ENV["suite"],
    "region": ENV["region"],
    "startedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "scenarios": [],
}

CHECKSUM_VECTORS = [
    ("CRC32", "y/Q5Jg=="),
    ("CRC32C", "4waSgw=="),
    ("CRC64NVME", "rosUhgp5mIg="),
    ("SHA1", "98O8HYCOBHMq32eZZczDTKeuNEE="),
    ("SHA256", "FeKw08M4keuw8e9gnsQZQgwg4yDOlMZfvIwzEkSOsiU="),
    ("SHA512", "2eZ2LdHI6vbWGzxhkvxAjU1tXxF20MKRabwk5xw/J0rSf81YEbMT1oH35V7ALXPUmclUVba1u1A6z1dPuo/+hQ=="),
    ("MD5", "JfnnlDI7RTiF9RgfG2JNCw=="),
    ("XXHASH3", "ctyxi2ehff8="),
    ("XXHASH64", "jLhB20DmroM="),
    ("XXHASH128", "MxGUd+3l3NXpcWQnaB1YYA=="),
]
CHECKSUM_MEMBER = {
    "CRC32": "ChecksumCRC32",
    "CRC32C": "ChecksumCRC32C",
    "CRC64NVME": "ChecksumCRC64NVME",
    "SHA1": "ChecksumSHA1",
    "SHA256": "ChecksumSHA256",
    "SHA512": "ChecksumSHA512",
    "MD5": "ChecksumMD5",
    "XXHASH3": "ChecksumXXHASH3",
    "XXHASH64": "ChecksumXXHASH64",
    "XXHASH128": "ChecksumXXHASH128",
}
CHECKSUM_MULTIPART_DIGESTS = {
    "CRC32": "7kxlUA==-1",
    "CRC32C": "pzJFoA==-1",
    "CRC64NVME": "rosUhgp5mIg=",
    "SHA1": "zGcEPHvP9e6lVmvZsfPHT9mlz10=-1",
    "SHA256": "KSsNAHVmgy25S/rmic1w0at3KBH9RLn0nYVQ7p6mpJQ=-1",
    "SHA512": "BAhVESR8pFuv/S2pHMrDSxjHVgcYCwozEda98ahLvKJ8ll4B1SyOb7caBgdNEU6tpyb0mS26scvZwucvSD0i8A==-1",
    "MD5": "WSfF1k2UpXhvkAA6om0BWQ==-1",
    "XXHASH3": "ksPmtVIgSbU=-1",
    "XXHASH64": "aIYCMYPSWcc=-1",
    "XXHASH128": "qhtapxAN/tUuBHXli2H9nQ==-1",
}
DEFAULT_MULTIPART_CRC32_DIGEST = "ePqHnQ==-2"

DELETE_WIRE_CAPTURES = []


def topology_tag():
    if ENV["topology"] == "fs":
        return "topology-fs-success"
    if ENV["topology"] == "single-pool":
        return "topology-single-pool-success"
    return ""


def _capture_delete_objects(request, **kwargs):
    def header_text(value):
        if isinstance(value, (bytes, bytearray)):
            return bytes(value).decode("utf-8")
        return str(value)

    headers = {header_text(name).lower(): header_text(value) for name, value in (request.headers or {}).items()}
    body = request.body
    if isinstance(body, (bytes, bytearray)):
        data = bytes(body)
    elif hasattr(body, "read"):
        position = body.tell() if hasattr(body, "tell") else None
        data = body.read()
        if position is not None:
            body.seek(position)
    else:
        raise AssertionError(f"unsupported DeleteObjects wire body type {type(body)!r}")
    DELETE_WIRE_CAPTURES.append({"headers": headers, "body": data})


def assert_delete_objects_wire_captures():
    if not DELETE_WIRE_CAPTURES:
        raise AssertionError("no DeleteObjects wire request captured")
    header_value = ""
    for capture in DELETE_WIRE_CAPTURES:
        value = capture["headers"].get("x-amz-checksum-crc32", "")
        if not value:
            raise AssertionError(f"DeleteObjects omitted x-amz-checksum-crc32 headers={capture['headers']}")
        want = base64.b64encode((zlib.crc32(capture["body"]) & 0xFFFFFFFF).to_bytes(4, "big")).decode()
        if value != want:
            raise AssertionError(f"DeleteObjects x-amz-checksum-crc32={value} want {want}")
        header_value = value
    DELETE_WIRE_CAPTURES.clear()
    return header_value


def api_code(err):
    if isinstance(err, ClientError):
        return err.response.get("Error", {}).get("Code", "")
    return getattr(err, "response", {}).get("Error", {}).get("Code", "") if hasattr(err, "response") else ""


def pattern_data(size, seed):
    return bytes(((i * 31 + seed * 17) % 251) for i in range(size))


def bucket_name(suffix):
    name = f"{ENV['prefix']}-{suffix}".lower().replace("_", "-").replace(".", "-")
    return name[:63].strip("-")


def ensure_bucket(bucket, versioned=False, lock_enabled=False):
    try:
        kwargs = {"Bucket": bucket}
        if lock_enabled:
            kwargs["ObjectLockEnabledForBucket"] = True
        client.create_bucket(**kwargs)
    except ClientError as err:
        if api_code(err) not in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
            raise
    if versioned:
        client.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})


def expect_code(fn, *codes):
    try:
        fn()
    except ClientError as err:
        if api_code(err) in codes:
            return err
        raise AssertionError(f"expected error {codes}, got {api_code(err)}: {err}") from err
    raise AssertionError(f"expected error {codes}, got success")


def run_scenario(name, tags, fn):
    print(f"boto3: running {name}", file=sys.stderr)
    scenario = {"name": name, "status": "passed", "tags": list(tags)}
    try:
        extra = fn()
        if extra:
            if "tags" in extra:
                scenario["tags"].extend(extra["tags"])
            if "details" in extra:
                scenario["details"] = extra["details"]
    except Exception as err:  # noqa: BLE001
        import traceback

        scenario["status"] = "failed"
        scenario["error"] = "".join(traceback.format_exception(type(err), err, err.__traceback__))
        print(f"boto3: FAILED {name}: {err}", file=sys.stderr)
    RESULT["scenarios"].append(scenario)


def set_checksum(kwargs, algorithm, digest):
    kwargs["ChecksumAlgorithm"] = algorithm
    kwargs[CHECKSUM_MEMBER[algorithm]] = digest


def scenario_default_put_get():
    bucket = bucket_name("default")
    ensure_bucket(bucket)
    payload = pattern_data((1 << 20) + 17, 3)
    put = client.put_object(Bucket=bucket, Key="default.bin", Body=payload)
    algorithm = next((a for a, m in CHECKSUM_MEMBER.items() if put.get(m)), "")
    if not algorithm:
        raise AssertionError(f"default PutObject returned no checksum: {put}")
    got = client.get_object(Bucket=bucket, Key="default.bin")
    if got["Body"].read() != payload:
        raise AssertionError("default GetObject payload mismatch")
    head = client.head_object(Bucket=bucket, Key="default.bin")
    if head["ContentLength"] != len(payload):
        raise AssertionError(f"HeadObject length {head['ContentLength']}")
    tags = [topology_tag()] if topology_tag() else []
    return {"tags": tags, "details": {"defaultAlgorithm": algorithm, "defaultDigest": put[CHECKSUM_MEMBER[algorithm]]}}


def scenario_default_multipart():
    bucket = bucket_name("default-mp")
    ensure_bucket(bucket)
    part1 = pattern_data(5 << 20, 5)
    part2 = pattern_data((1 << 20) + 3, 7)
    payload = part1 + part2
    # boto3/botocore defaults request checksum calculation to CRC32 for bodies;
    # declare that same default at multipart initiation.
    created = client.create_multipart_upload(Bucket=bucket, Key="default-mp.bin", ChecksumAlgorithm="CRC32")
    up1 = client.upload_part(
        Bucket=bucket,
        Key="default-mp.bin",
        UploadId=created["UploadId"],
        PartNumber=1,
        Body=part1,
    )
    up2 = client.upload_part(
        Bucket=bucket,
        Key="default-mp.bin",
        UploadId=created["UploadId"],
        PartNumber=2,
        Body=part2,
    )
    completed = client.complete_multipart_upload(
        Bucket=bucket,
        Key="default-mp.bin",
        UploadId=created["UploadId"],
        MultipartUpload={
            "Parts": [
                {"PartNumber": 1, "ETag": up1["ETag"], "ChecksumCRC32": up1["ChecksumCRC32"]},
                {"PartNumber": 2, "ETag": up2["ETag"], "ChecksumCRC32": up2["ChecksumCRC32"]},
            ]
        },
    )
    if completed.get("ChecksumCRC32") != DEFAULT_MULTIPART_CRC32_DIGEST:
        raise AssertionError(
            f"default multipart completion CRC32={completed.get('ChecksumCRC32')} want {DEFAULT_MULTIPART_CRC32_DIGEST}"
        )
    got = client.get_object(Bucket=bucket, Key="default-mp.bin", ChecksumMode="ENABLED")
    if got["Body"].read() != payload:
        raise AssertionError("default multipart payload mismatch")
    if got.get("ChecksumCRC32") != DEFAULT_MULTIPART_CRC32_DIGEST or got.get("ChecksumType") != "COMPOSITE":
        raise AssertionError(
            f"default multipart GetObject CRC32={got.get('ChecksumCRC32')} type={got.get('ChecksumType')} "
            f"want {DEFAULT_MULTIPART_CRC32_DIGEST}/COMPOSITE"
        )
    return {
        "details": {
            "uploadId": created["UploadId"],
            "defaultPartAlgorithm": "CRC32",
            "checksumCRC32": got.get("ChecksumCRC32"),
            "expectedDigest": DEFAULT_MULTIPART_CRC32_DIGEST,
        }
    }


def scenario_response_validation():
    bucket = bucket_name("validation")
    ensure_bucket(bucket)
    payload = pattern_data((2 << 20) + 9, 11)
    put = client.put_object(Bucket=bucket, Key="validate.bin", Body=payload, ChecksumAlgorithm="SHA256")
    digest = put.get("ChecksumSHA256")
    if not digest:
        raise AssertionError("validated PutObject missing SHA256")
    got = client.get_object(Bucket=bucket, Key="validate.bin", ChecksumMode="ENABLED")
    if got["Body"].read() != payload:
        raise AssertionError("validated GetObject payload mismatch")
    if got.get("ChecksumSHA256") != digest:
        raise AssertionError("validated GetObject checksum mismatch")
    head = client.head_object(Bucket=bucket, Key="validate.bin", ChecksumMode="ENABLED")
    if head.get("ChecksumSHA256") != digest:
        raise AssertionError("validated HeadObject checksum mismatch")
    return {"details": {"algorithm": "SHA256", "digest": digest}}


def scenario_listings():
    bucket = bucket_name("list")
    ensure_bucket(bucket, versioned=ENV["topology"] != "fs")
    for i in range(2):
        client.put_object(
            Bucket=bucket,
            Key=f"list/{i}.txt",
            Body=pattern_data(1024 + i, i + 1),
            ChecksumAlgorithm="CRC32",
        )
    paginator = client.get_paginator("list_objects_v2")
    keys = set()
    saw_checksum = False
    for page in paginator.paginate(Bucket=bucket, Prefix="list/", PaginationConfig={"PageSize": 1}):
        for obj in page.get("Contents", []):
            keys.add(obj["Key"])
            if obj.get("ChecksumAlgorithm") and obj.get("ChecksumType"):
                saw_checksum = True
    if len(keys) != 2 or not saw_checksum:
        raise AssertionError(f"ListObjectsV2 keys={keys} checksum={saw_checksum}")
    if ENV["topology"] == "fs":
        expect_code(lambda: client.list_object_versions(Bucket=bucket, Prefix="list/"), "NotImplemented")
        return {"details": {"objects": len(keys), "versionsUnsupported": "NotImplemented"}}
    versions = client.list_object_versions(Bucket=bucket, Prefix="list/")
    if len(versions.get("Versions", [])) < 2:
        raise AssertionError("ListObjectVersions missing fixture versions")
    return {"details": {"objects": len(keys), "versions": len(versions["Versions"])}}


def scenario_attributes():
    bucket = bucket_name("attributes")
    ensure_bucket(bucket)
    payload = b"123456789"
    put = client.put_object(Bucket=bucket, Key="single.bin", Body=payload, ChecksumAlgorithm="SHA256")
    digest = put["ChecksumSHA256"]
    attrs = client.get_object_attributes(
        Bucket=bucket,
        Key="single.bin",
        ObjectAttributes=["ETag", "Checksum", "ObjectSize", "StorageClass"],
    )
    if (
        not attrs.get("ETag")
        or attrs.get("ObjectSize") != len(payload)
        or attrs.get("Checksum", {}).get("ChecksumSHA256") != digest
    ):
        raise AssertionError(f"single attributes mismatch: {attrs}")
    part1 = pattern_data(5 << 20, 13)
    part2 = pattern_data(17, 15)
    all_data = part1 + part2
    created = client.create_multipart_upload(Bucket=bucket, Key="multi.bin", ChecksumAlgorithm="SHA256")
    up1 = client.upload_part(
        Bucket=bucket,
        Key="multi.bin",
        UploadId=created["UploadId"],
        PartNumber=1,
        Body=part1,
        ChecksumAlgorithm="SHA256",
    )
    up2 = client.upload_part(
        Bucket=bucket,
        Key="multi.bin",
        UploadId=created["UploadId"],
        PartNumber=2,
        Body=part2,
        ChecksumAlgorithm="SHA256",
    )
    complete = client.complete_multipart_upload(
        Bucket=bucket,
        Key="multi.bin",
        UploadId=created["UploadId"],
        MultipartUpload={
            "Parts": [
                {
                    "PartNumber": 1,
                    "ETag": up1["ETag"],
                    "ChecksumSHA256": up1["ChecksumSHA256"],
                },
                {
                    "PartNumber": 2,
                    "ETag": up2["ETag"],
                    "ChecksumSHA256": up2["ChecksumSHA256"],
                },
            ]
        },
    )
    if client.get_object(Bucket=bucket, Key="multi.bin")["Body"].read() != all_data:
        raise AssertionError("multipart attributes object mismatch")
    mattrs = client.get_object_attributes(
        Bucket=bucket,
        Key="multi.bin",
        ObjectAttributes=["ETag", "Checksum", "ObjectParts", "ObjectSize"],
    )
    parts = mattrs.get("ObjectParts", {})
    complete_digest = complete["ChecksumSHA256"]
    if not complete_digest.endswith("-2"):
        raise AssertionError(f"composite completion digest missing -2 suffix: {complete_digest}")
    root_digest = mattrs.get("Checksum", {}).get("ChecksumSHA256")
    if (
        parts.get("TotalPartsCount") != 2
        or len(parts.get("Parts", [])) != 2
        or mattrs.get("ObjectSize") != len(all_data)
        or root_digest != complete_digest[: -len("-2")]
    ):
        raise AssertionError(f"multipart attributes mismatch: {mattrs} completion={complete_digest}")
    return {"details": {"multipartDigest": complete_digest, "attributesDigest": root_digest}}


def scenario_get_part():
    bucket = bucket_name("getpart")
    ensure_bucket(bucket)
    part1 = pattern_data(5 << 20, 21)
    part2 = pattern_data(23, 22)
    created = client.create_multipart_upload(Bucket=bucket, Key="part-object", ChecksumAlgorithm="SHA256")
    up1 = client.upload_part(
        Bucket=bucket,
        Key="part-object",
        UploadId=created["UploadId"],
        PartNumber=1,
        Body=part1,
        ChecksumAlgorithm="SHA256",
    )
    up2 = client.upload_part(
        Bucket=bucket,
        Key="part-object",
        UploadId=created["UploadId"],
        PartNumber=2,
        Body=part2,
        ChecksumAlgorithm="SHA256",
    )
    in_progress = client.get_part(
        Bucket=bucket,
        Key="part-object",
        UploadId=created["UploadId"],
        PartNumber=1,
        ChecksumMode="ENABLED",
    )
    if (
        in_progress["Body"].read() != part1
        or in_progress.get("MultipartUploadStatus") != "IN_PROGRESS"
        or in_progress.get("ChecksumSHA256") != up1["ChecksumSHA256"]
    ):
        raise AssertionError(f"in-progress GetPart mismatch: {in_progress}")
    client.complete_multipart_upload(
        Bucket=bucket,
        Key="part-object",
        UploadId=created["UploadId"],
        MultipartUpload={
            "Parts": [
                {"PartNumber": 1, "ETag": up1["ETag"], "ChecksumSHA256": up1["ChecksumSHA256"]},
                {"PartNumber": 2, "ETag": up2["ETag"], "ChecksumSHA256": up2["ChecksumSHA256"]},
            ]
        },
    )
    completed = client.get_part(
        Bucket=bucket,
        Key="part-object",
        UploadId=created["UploadId"],
        PartNumber=2,
        ChecksumMode="ENABLED",
    )
    if (
        completed["Body"].read() != part2
        or completed.get("MultipartUploadStatus") != "COMPLETED"
        or completed.get("ChecksumSHA256") != up2["ChecksumSHA256"]
    ):
        raise AssertionError(f"completed GetPart mismatch: {completed}")
    expect_code(
        lambda: client.get_part(
            Bucket=bucket,
            Key="part-object",
            UploadId=created["UploadId"],
            PartNumber=9,
        ),
        "NoSuchPart",
    )
    return {"details": {"part1Bytes": len(part1), "part2Bytes": len(part2)}}


def scenario_algorithms_extended():
    bucket = bucket_name("algorithms")
    ensure_bucket(bucket)
    payload = b"123456789"
    tags = ["algorithms-extended"]
    for algorithm, digest in CHECKSUM_VECTORS:
        key = f"ordinary-{algorithm.lower()}"
        put_kwargs = {"Bucket": bucket, "Key": key, "Body": payload}
        set_checksum(put_kwargs, algorithm, digest)
        put = client.put_object(**put_kwargs)
        if put.get(CHECKSUM_MEMBER[algorithm]) != digest:
            raise AssertionError(f"{algorithm} PutObject checksum {put.get(CHECKSUM_MEMBER[algorithm])} want {digest}")
        got = client.get_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
        if got["Body"].read() != payload or got.get(CHECKSUM_MEMBER[algorithm]) != digest:
            raise AssertionError(f"{algorithm} GetObject checksum mismatch")
        tags.append(f"boto-algo-ordinary:{algorithm}")

        mpk = f"multipart-{algorithm.lower()}"
        created = client.create_multipart_upload(Bucket=bucket, Key=mpk, ChecksumAlgorithm=algorithm)
        part_kwargs = {
            "Bucket": bucket,
            "Key": mpk,
            "UploadId": created["UploadId"],
            "PartNumber": 1,
            "Body": payload,
        }
        set_checksum(part_kwargs, algorithm, digest)
        part = client.upload_part(**part_kwargs)
        if part.get(CHECKSUM_MEMBER[algorithm]) != digest:
            raise AssertionError(f"{algorithm} UploadPart checksum {part.get(CHECKSUM_MEMBER[algorithm])} want {digest}")
        complete_part = {"PartNumber": 1, "ETag": part["ETag"], CHECKSUM_MEMBER[algorithm]: digest}
        completed_mp = client.complete_multipart_upload(
            Bucket=bucket,
            Key=mpk,
            UploadId=created["UploadId"],
            MultipartUpload={"Parts": [complete_part]},
        )
        expected_mp = CHECKSUM_MULTIPART_DIGESTS[algorithm]
        if completed_mp.get(CHECKSUM_MEMBER[algorithm]) != expected_mp:
            raise AssertionError(
                f"{algorithm} CompleteMultipartUpload digest={completed_mp.get(CHECKSUM_MEMBER[algorithm])} want {expected_mp}"
            )
        got_mp = client.get_object(Bucket=bucket, Key=mpk, ChecksumMode="ENABLED")
        if got_mp["Body"].read() != payload or got_mp.get(CHECKSUM_MEMBER[algorithm]) != expected_mp:
            raise AssertionError(
                f"{algorithm} multipart GetObject digest={got_mp.get(CHECKSUM_MEMBER[algorithm])} want {expected_mp}"
            )
        tags.append(f"boto-algo-multipart:{algorithm}")
    return {"tags": tags, "details": {"algorithms": [a for a, _ in CHECKSUM_VECTORS]}}


def scenario_anonymous_unsigned_trailer():
    bucket = bucket_name("trailer")
    ensure_bucket(bucket)
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": ["s3:PutObject"],
                "Resource": [f"arn:aws:s3:::{bucket}/*"],
            }
        ],
    }
    client.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    payload = b"boto3 anonymous unsigned trailer payload"
    key = "anonymous-trailer.txt"
    digest = base64.b64encode(hashlib.sha256(payload).digest()).decode()
    chunk_hex = format(len(payload), "x")
    body = (
        f"{chunk_hex}\r\n".encode()
        + payload
        + b"\r\n0\r\n"
        + f"x-amz-checksum-sha256:{digest}\r\n\r\n".encode()
    )
    parsed = urllib.parse.urlparse(ENV["endpoint"])
    context = ssl.create_default_context(cafile=ENV["cacert"]) if ENV["cacert"] else ssl.create_default_context()
    conn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, context=context, timeout=30)
    amz_date = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    headers = {
        "Content-Encoding": "aws-chunked",
        "X-Amz-Content-Sha256": "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
        "X-Amz-Date": amz_date,
        "X-Amz-Decoded-Content-Length": str(len(payload)),
        "X-Amz-Trailer": "x-amz-checksum-sha256",
        "Content-Length": str(len(body)),
        "Content-Type": "application/octet-stream",
    }
    conn.request("PUT", f"/{bucket}/{key}", body=body, headers=headers)
    response = conn.getresponse()
    response_body = response.read()
    conn.close()
    if response.status != 200:
        raise AssertionError(f"anonymous unsigned trailer status={response.status} body={response_body!r}")
    got = client.get_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    if got["Body"].read() != payload or got.get("ChecksumSHA256") != digest:
        raise AssertionError("anonymous unsigned trailer readback mismatch")
    return {"tags": ["trailer-anonymous-unsigned"], "details": {"checksum": digest}}


def scenario_delete_objects_checksum_etag():
    bucket = bucket_name("deleteobjects")
    ensure_bucket(bucket)
    event_name = "before-send.s3.DeleteObjects"
    wire_calls = 0

    def run_delete(**kwargs):
        nonlocal wire_calls
        DELETE_WIRE_CAPTURES.clear()
        output = None
        failure = None
        try:
            output = client.delete_objects(**kwargs)
        except ClientError as err:
            failure = err
        wire_header_value = assert_delete_objects_wire_captures()
        wire_calls += 1
        return output, failure, wire_header_value

    def head_missing(key):
        try:
            client.head_object(Bucket=bucket, Key=key)
        except ClientError as err:
            return api_code(err) in ("404", "NotFound", "NoSuchKey")
        return False

    client.meta.events.register(event_name, _capture_delete_objects)
    try:
        matched = client.put_object(Bucket=bucket, Key="batch/matched", Body=b"delete matched")
        client.put_object(Bucket=bucket, Key="batch/mismatch", Body=b"keep mismatch")
        output, failure, wire_header_value = run_delete(
            Bucket=bucket,
            Delete={
                "Objects": [
                    {"Key": "batch/matched", "ETag": matched["ETag"]},
                    {"Key": "batch/mismatch", "ETag": '"wrong-etag"'},
                ]
            },
        )
        if failure is not None:
            raise failure
        deleted = output.get("Deleted", [])
        if len(deleted) != 1 or deleted[0].get("Key") != "batch/matched":
            raise AssertionError(f"conditional DeleteObjects Deleted={deleted}")
        errors = output.get("Errors", [])
        if len(errors) != 1 or errors[0].get("Key") != "batch/mismatch" or errors[0].get("Code") != "PreconditionFailed":
            raise AssertionError(f"conditional DeleteObjects Errors={errors}")
        if not head_missing("batch/matched"):
            raise AssertionError("matched conditional DeleteObjects object remains")
        if client.get_object(Bucket=bucket, Key="batch/mismatch")["Body"].read() != b"keep mismatch":
            raise AssertionError("mismatched conditional DeleteObjects mutated object")

        duplicate = client.put_object(Bucket=bucket, Key="batch/duplicate", Body=b"delete duplicate")
        output, failure, _ = run_delete(
            Bucket=bucket,
            Delete={
                "Objects": [
                    {"Key": "batch/duplicate", "ETag": duplicate["ETag"]},
                    {"Key": "batch/duplicate", "ETag": duplicate["ETag"]},
                ]
            },
        )
        if failure is not None:
            raise failure
        deleted = output.get("Deleted", [])
        if len(deleted) != 2 or any(item.get("Key") != "batch/duplicate" for item in deleted) or output.get("Errors"):
            raise AssertionError(f"duplicate DeleteObjects output={output}")
        if not head_missing("batch/duplicate"):
            raise AssertionError("duplicate DeleteObjects object remains")

        conflict = client.put_object(Bucket=bucket, Key="batch/conflict", Body=b"keep conflict")
        output, failure, _ = run_delete(
            Bucket=bucket,
            Delete={
                "Objects": [
                    {"Key": "batch/conflict", "ETag": conflict["ETag"]},
                    {"Key": "batch/conflict", "ETag": '"other-etag"'},
                ]
            },
        )
        if api_code(failure) != "InvalidRequest":
            raise AssertionError(f"conflicting duplicate DeleteObjects expected InvalidRequest, got {api_code(failure)}")
        if client.get_object(Bucket=bucket, Key="batch/conflict")["Body"].read() != b"keep conflict":
            raise AssertionError("conflicting duplicate DeleteObjects mutated object")

        etag_version = client.put_object(Bucket=bucket, Key="batch/etag-version", Body=b"keep etag version")
        output, failure, _ = run_delete(
            Bucket=bucket,
            Delete={"Objects": [{"Key": "batch/etag-version", "ETag": etag_version["ETag"], "VersionId": "null"}]},
        )
        if api_code(failure) != "InvalidRequest":
            raise AssertionError(f"ETag+VersionId DeleteObjects expected InvalidRequest, got {api_code(failure)}")
        if client.get_object(Bucket=bucket, Key="batch/etag-version")["Body"].read() != b"keep etag version":
            raise AssertionError("ETag+VersionId DeleteObjects mutated object")

        tags = ["deleteobjects-etag", "deleteobjects-duplicate-conflict", "negative-no-mutation"]
        details = {
            "wireChecksumHeader": "x-amz-checksum-crc32",
            "wireChecksumValue": wire_header_value,
            "duplicateDeleted": 2,
            "conflictRejectedCode": "InvalidRequest",
            "etagVersionRejected": "InvalidRequest",
        }
        if ENV["topology"] == "single-pool":
            versioned_bucket = bucket_name("deleteobjects-versioned")
            ensure_bucket(versioned_bucket, versioned=True)
            first = client.put_object(Bucket=versioned_bucket, Key="versioned-key", Body=b"version one")
            second = client.put_object(Bucket=versioned_bucket, Key="versioned-key", Body=b"version two")
            if not first.get("VersionId") or not second.get("VersionId") or first["VersionId"] == second["VersionId"]:
                raise AssertionError(f"version ids not distinct: {first.get('VersionId')}/{second.get('VersionId')}")
            output, failure, _ = run_delete(
                Bucket=versioned_bucket,
                Delete={"Objects": [{"Key": "versioned-key", "ETag": second["ETag"], "VersionId": second["VersionId"]}]},
            )
            if api_code(failure) != "InvalidRequest":
                raise AssertionError(f"versioned ETag+VersionId expected InvalidRequest, got {api_code(failure)}")
            before = client.list_object_versions(Bucket=versioned_bucket, Prefix="versioned-key")
            if len(before.get("Versions", [])) != 2:
                raise AssertionError(f"versioned rejection changed history {before.get('Versions')}")
            output, failure, _ = run_delete(
                Bucket=versioned_bucket,
                Delete={"Objects": [{"Key": "versioned-key", "VersionId": first["VersionId"]}]},
            )
            if failure is not None:
                raise failure
            if not any(
                item.get("Key") == "versioned-key" and item.get("VersionId") == first["VersionId"]
                for item in output.get("Deleted", [])
            ):
                raise AssertionError(f"versioned DeleteObjects Deleted={output.get('Deleted')}")
            if client.get_object(Bucket=versioned_bucket, Key="versioned-key")["Body"].read() != b"version two":
                raise AssertionError("versioned DeleteObjects changed current version")
            after = client.list_object_versions(Bucket=versioned_bucket, Prefix="versioned-key")
            if len(after.get("Versions", [])) != 1 or after["Versions"][0].get("VersionId") != second["VersionId"]:
                raise AssertionError(f"versioned DeleteObjects remaining versions {after.get('Versions')}")
            tags.append("deleteobjects-version")
            details["versionedDeletedVersionId"] = first["VersionId"]
            details["versionedRemainingVersionId"] = second["VersionId"]
        details["deleteObjectsWireCallsChecked"] = wire_calls
        return {"tags": tags, "details": details}
    finally:
        client.meta.events.unregister(event_name, _capture_delete_objects)


def scenario_event_hold():
    bucket = bucket_name("eventhold")
    ensure_bucket(bucket, versioned=True, lock_enabled=True)
    client.put_object_lock_configuration(
        Bucket=bucket,
        ObjectLockConfiguration={
            "ObjectLockEnabled": "Enabled",
            "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "DefaultEventHold": {"Days": 7}}},
        },
    )
    client.put_object(Bucket=bucket, Key="default-event", Body=b"default event hold")
    head = client.head_object(Bucket=bucket, Key="default-event")
    if head.get("ObjectLockEventHold") != "ON" or head.get("ObjectLockEventHoldDurationDays") != 7:
        raise AssertionError(f"default event headers {head.get('ObjectLockEventHold')}/{head.get('ObjectLockEventHoldDurationDays')}")
    put = client.put_object(
        Bucket=bucket,
        Key="explicit-event",
        Body=b"explicit event hold",
        ObjectLockMode="GOVERNANCE",
        ObjectLockEventHold="ON",
        ObjectLockEventHoldDurationDays=5,
    )
    retention = client.get_object_retention(Bucket=bucket, Key="explicit-event", VersionId=put["VersionId"])["Retention"]
    if (
        retention.get("EventHold") != "ON"
        or retention.get("EventHoldDuration", {}).get("Days") != 5
        or not retention.get("RetainUntilDate")
    ):
        raise AssertionError(f"explicit event retention {retention}")
    client.put_object_retention(
        Bucket=bucket,
        Key="explicit-event",
        VersionId=put["VersionId"],
        Retention={"EventHold": "OFF"},
    )
    released = client.get_object_retention(Bucket=bucket, Key="explicit-event", VersionId=put["VersionId"])["Retention"]
    if released.get("EventHold") != "OFF" or not released.get("RetainUntilDate"):
        raise AssertionError(f"released event retention {released}")
    return {"tags": ["event-hold"], "details": {"defaultDays": 7, "explicitDays": 5}}


def scenario_negative_no_mutation():
    bucket = bucket_name("negative")
    ensure_bucket(bucket)
    zero = base64.b64encode(bytes(32)).decode()
    expect_code(
        lambda: client.put_object(
            Bucket=bucket,
            Key="bad-checksum",
            Body=b"bad checksum payload",
            ChecksumAlgorithm="SHA256",
            ChecksumSHA256=zero,
        ),
        "BadDigest",
    )
    expect_code(lambda: client.head_object(Bucket=bucket, Key="bad-checksum"), "404", "NotFound", "NoSuchKey")
    expect_code(
        lambda: client.put_object(
            Bucket=bucket,
            Key="kms-object",
            Body=b"reject kms",
            ServerSideEncryption="aws:kms",
        ),
        "NotImplemented",
    )
    expect_code(lambda: client.head_object(Bucket=bucket, Key="kms-object"), "404", "NotFound", "NoSuchKey")
    payload = b"conditional delete preserve"
    put = client.put_object(Bucket=bucket, Key="delete-cond", Body=payload)
    expect_code(
        lambda: client.delete_object(Bucket=bucket, Key="delete-cond", IfMatch='"wrong-etag"'),
        "PreconditionFailed",
    )
    if client.get_object(Bucket=bucket, Key="delete-cond")["Body"].read() != payload:
        raise AssertionError("failed conditional delete mutated object")
    client.delete_object(Bucket=bucket, Key="delete-cond", IfMatch=put["ETag"])
    if ENV["topology"] == "fs":
        expect_code(
            lambda: client.put_object_lock_configuration(
                Bucket=bucket,
                ObjectLockConfiguration={
                    "ObjectLockEnabled": "Enabled",
                    "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "DefaultEventHold": {"Days": 5}}},
                },
            ),
            "NotImplemented",
        )
    return {"tags": ["negative-no-mutation"], "details": {"wrongChecksum": "BadDigest", "kms": "NotImplemented"}}


SCENARIOS = {
    "default-put-get": (["default-checksum", "ordinary-upload-download"], scenario_default_put_get),
    "default-multipart": (["default-checksum", "multipart-upload-download"], scenario_default_multipart),
    "response-validation": (["response-validation", "default-checksum"], scenario_response_validation),
    "listings": (["listing", "listing-checksum"], scenario_listings),
    "attributes": (["attributes"], scenario_attributes),
    "getpart": (["getpart"], scenario_get_part),
    "algorithms-extended": (["algorithms-extended"], scenario_algorithms_extended),
    "trailer-anonymous-unsigned": (["trailer-anonymous-unsigned"], scenario_anonymous_unsigned_trailer),
    "delete-objects-checksum-etag": (["deleteobjects-checksum"], scenario_delete_objects_checksum_etag),
    "negative-no-mutation": (["negative-no-mutation"], scenario_negative_no_mutation),
    "event-hold": (["event-hold"], scenario_event_hold),
}
ORDER = [
    "default-put-get",
    "default-multipart",
    "response-validation",
    "listings",
    "attributes",
    "getpart",
    "algorithms-extended",
    "trailer-anonymous-unsigned",
    "delete-objects-checksum-etag",
    "negative-no-mutation",
]
if ENV["topology"] == "single-pool":
    ORDER.append("event-hold")

for scenario_name in ORDER:
    tags, fn = SCENARIOS[scenario_name]
    run_scenario(scenario_name, tags, fn)

RESULT["finishedAt"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
with open(ENV["results"], "w", encoding="utf-8") as handle:
    json.dump(RESULT, handle, indent=2, sort_keys=True, default=str)
    handle.write("\n")
if any(s["status"] != "passed" for s in RESULT["scenarios"]):
    sys.exit(1)
