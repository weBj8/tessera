#!/usr/bin/env python3
"""A multipart upload through several S3 nodes while one of them fails
(§18a.8), driven step by step by tests/vm/harness.sh:

s3fail.py start  EP STATE   create an upload, part 1 through EP
s3fail.py part   EP STATE   upload part 2 (64 MiB) through EP (the harness
                            kills EP's tess-s3d meanwhile: this may fail)
s3fail.py finish EP STATE   upload part 2 through EP, complete through EP,
                            read the object back

Keys come from S3_ACCESS and S3_SECRET, the bucket from S3_BUCKET.
"""

import hashlib
import json
import os
import sys

import boto3
from botocore.config import Config

PART = 64 << 20


def client(ep):
    return boto3.client(
        "s3",
        endpoint_url=ep,
        aws_access_key_id=os.environ["S3_ACCESS"],
        aws_secret_access_key=os.environ["S3_SECRET"],
        region_name="us-east-1",
        config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}),
    )


def data(n):
    # Deterministic, so every step can rebuild a part.
    return hashlib.sha256(str(n).encode()).digest() * (PART // 32)


def main():
    cmd, ep, state = sys.argv[1], sys.argv[2], sys.argv[3]
    b = os.environ["S3_BUCKET"]
    c = client(ep)
    if cmd == "start":
        up = c.create_multipart_upload(Bucket=b, Key="s3fail/big")["UploadId"]
        e1 = c.upload_part(Bucket=b, Key="s3fail/big", UploadId=up, PartNumber=1, Body=data(1))["ETag"]
        json.dump({"id": up, "e1": e1}, open(state, "w"))
        print("s3fail: upload", up, "part 1 through", ep)
    elif cmd == "part":
        s = json.load(open(state))
        try:
            c.upload_part(Bucket=b, Key="s3fail/big", UploadId=s["id"], PartNumber=2, Body=data(2))
            print("s3fail: part 2 went through", ep)
        except Exception as e:
            print("s3fail: part 2 through", ep, "failed:", type(e).__name__)
    elif cmd == "finish":
        s = json.load(open(state))
        e2 = c.upload_part(Bucket=b, Key="s3fail/big", UploadId=s["id"], PartNumber=2, Body=data(2))["ETag"]
        c.complete_multipart_upload(
            Bucket=b,
            Key="s3fail/big",
            UploadId=s["id"],
            MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": s["e1"]}, {"PartNumber": 2, "ETag": e2}]},
        )
        got = c.get_object(Bucket=b, Key="s3fail/big")["Body"].read()
        if got != data(1) + data(2):
            print("FAIL s3fail: the completed object differs")
            sys.exit(1)
        c.delete_object(Bucket=b, Key="s3fail/big")
        print("s3fail: completed through", ep, "after the failure")


main()
