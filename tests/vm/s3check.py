#!/usr/bin/env python3
"""S3 checks of tess-s3d (§18a) through boto3.

s3check.py --access AK --secret SK --bucket B ENDPOINT [ENDPOINT...]

Objects are written through the first endpoint and read, listed and
completed through the others, so with one endpoint per S3 node the checks
also cover what one node sees of another's writes. Optional:

  --posix DIR        the bucket's directory as mounted here: objects and
                     files are read both ways
  --other AK:SK      a second account, which must be refused the bucket
  --create NAME      CreateBucket/DeleteBucket NAME (needs tesserad)
  --insecure         don't check TLS certificates (a test proxy)

Prints one line per check and "s3check: N checks passed"; exits 1 at the
first failure.
"""

import argparse
import hashlib
import io
import os
import random
import sys
import time
import urllib.parse
import urllib.request

import boto3
import botocore
from botocore.config import Config
from boto3.s3.transfer import TransferConfig

ARGS = None
N = 0


def check(name, cond, detail=""):
    global N
    if not cond:
        print(f"FAIL {name} {detail}", flush=True)
        sys.exit(1)
    N += 1
    print(f"ok   {name}", flush=True)


def client(endpoint, access=None, secret=None, **cfg):
    return boto3.client(
        "s3",
        endpoint_url=endpoint,
        aws_access_key_id=access or ARGS.access,
        aws_secret_access_key=secret or ARGS.secret,
        region_name="us-east-1",
        verify=not ARGS.insecure,
        config=Config(
            s3={"addressing_style": "path"},
            retries={"max_attempts": 2},
            **cfg,
        ),
    )


def code_of(f):
    try:
        f()
    except botocore.exceptions.ClientError as e:
        return e.response["Error"]["Code"]
    return None


def md5(b):
    return hashlib.md5(b).hexdigest()


def eventually(name, f, secs=15):
    # Configuration changes reach the other S3 nodes within about a
    # second (§18a.1).
    t = time.time() + secs
    while not f():
        if time.time() > t:
            check(name, False, "not within %d s" % secs)
        time.sleep(0.2)
    check(name, True)


def main():
    global ARGS
    p = argparse.ArgumentParser()
    p.add_argument("endpoints", nargs="+")
    p.add_argument("--access", required=True)
    p.add_argument("--secret", required=True)
    p.add_argument("--bucket", required=True)
    p.add_argument("--posix")
    p.add_argument("--other")
    p.add_argument("--create")
    p.add_argument("--insecure", action="store_true")
    p.add_argument("--prefix", default="s3check/")
    ARGS = p.parse_args()
    if ARGS.insecure:
        import urllib3

        urllib3.disable_warnings()
    cs = [client(e) for e in ARGS.endpoints]
    w = cs[0]
    r = cs[-1]
    B = ARGS.bucket
    P = ARGS.prefix

    # Objects: data, ETag, metadata, read through another node.
    body = os.urandom(100_000)
    put = w.put_object(
        Bucket=B,
        Key=P + "obj.bin",
        Body=body,
        ContentType="application/x-test",
        Metadata={"color": "blue", "n": "1"},
    )
    check("put etag is the md5", put["ETag"] == f'"{md5(body)}"', put["ETag"])
    for i, c in enumerate(cs):
        g = c.get_object(Bucket=B, Key=P + "obj.bin")
        data = g["Body"].read()
        check(f"get through endpoint {i}", data == body)
        check(
            f"metadata through endpoint {i}",
            g["Metadata"] == {"color": "blue", "n": "1"}
            and g["ContentType"] == "application/x-test",
            str(g["Metadata"]),
        )
    h = r.head_object(Bucket=B, Key=P + "obj.bin")
    check("head", h["ContentLength"] == len(body) and h["ETag"] == put["ETag"])
    # Over HTTPS boto3 sends aws-chunked bodies: that's no content coding.
    check("no aws-chunked content encoding", h.get("ContentEncoding") in (None, ""), str(h.get("ContentEncoding")))
    g = r.get_object(Bucket=B, Key=P + "obj.bin", Range="bytes=10-19")
    check("range", g["Body"].read() == body[10:20] and g["ContentRange"] == f"bytes 10-19/{len(body)}")
    check(
        "if-none-match gives 304",
        code_of(lambda: r.get_object(Bucket=B, Key=P + "obj.bin", IfNoneMatch=put["ETag"])) == "304",
    )
    check(
        "if-match mismatch gives 412",
        code_of(lambda: r.get_object(Bucket=B, Key=P + "obj.bin", IfMatch='"0"')) == "PreconditionFailed",
    )
    check("missing key", code_of(lambda: r.get_object(Bucket=B, Key=P + "nope")) == "NoSuchKey")
    check("missing bucket", code_of(lambda: r.list_objects_v2(Bucket="no-such-bucket-x")) == "NoSuchBucket")
    check(
        "if-none-match * refuses an existing key",
        code_of(lambda: w.put_object(Bucket=B, Key=P + "obj.bin", Body=b"x", IfNoneMatch="*"))
        == "PreconditionFailed",
    )
    w.put_object(Bucket=B, Key=P + "empty", Body=b"")
    check("empty object", r.get_object(Bucket=B, Key=P + "empty")["Body"].read() == b"")

    # Keys that need encoding.
    odd = [P + "odd/a b+c%d", P + "odd/ünï©ødé", P + "odd/q?x=1&y", P + "odd/~tilde!*'()"]
    for k in odd:
        w.put_object(Bucket=B, Key=k, Body=k.encode())
    for k in odd:
        check(f"odd key {k!r}", r.get_object(Bucket=B, Key=k)["Body"].read() == k.encode())
    lst = r.list_objects_v2(Bucket=B, Prefix=P + "odd/")
    check("odd keys listed", sorted(o["Key"] for o in lst["Contents"]) == sorted(odd), str(lst.get("Contents")))
    # Asked for explicitly, the keys come back encoded (botocore decodes
    # only the encoding it asks for itself).
    lst = r.list_objects_v2(Bucket=B, Prefix=P + "odd/", EncodingType="url")
    got = sorted(urllib.parse.unquote(o["Key"]) for o in lst["Contents"])
    check("url encoding-type", got == sorted(odd), str(got))

    # Listing order: S3's, not a directory walk's.
    keys = [P + "l/" + k for k in ["a-b", "a/b", "a/c/d", "a0", "b/x", "b-", "c"]]
    for k in keys:
        w.put_object(Bucket=B, Key=k, Body=b"1")
    # A key can't be an object and the directory of another (§18a.3).
    check(
        "object under an object refused",
        code_of(lambda: w.put_object(Bucket=B, Key=P + "l/c/x", Body=b"1")) == "InvalidRequest",
    )
    check(
        "object over a directory refused",
        code_of(lambda: w.put_object(Bucket=B, Key=P + "l/a", Body=b"1")) == "InvalidRequest",
    )
    got = [o["Key"] for o in r.list_objects_v2(Bucket=B, Prefix=P + "l/")["Contents"]]
    check("list order", got == sorted(keys), str(got))
    d = r.list_objects_v2(Bucket=B, Prefix=P + "l/", Delimiter="/")
    check(
        "delimiter",
        [o["Key"] for o in d["Contents"]] == [P + "l/a-b", P + "l/a0", P + "l/b-", P + "l/c"]
        and [x["Prefix"] for x in d["CommonPrefixes"]] == [P + "l/a/", P + "l/b/"],
        str(d),
    )
    # A listing cached on one node sees a key written through another.
    w.put_object(Bucket=B, Key=P + "l/a/zz", Body=b"1")
    got = [o["Key"] for o in r.list_objects_v2(Bucket=B, Prefix=P + "l/a/")["Contents"]]
    check("a cached listing sees a new key", P + "l/a/zz" in got, str(got))
    w.delete_object(Bucket=B, Key=P + "l/a/zz")
    got = [o["Key"] for o in r.list_objects_v2(Bucket=B, Prefix=P + "l/a/")["Contents"]]
    check("a cached listing loses a deleted key", P + "l/a/zz" not in got, str(got))
    pages = []
    kw = {}
    while True:
        x = r.list_objects_v2(Bucket=B, Prefix=P + "l/", MaxKeys=3, **kw)
        pages += [o["Key"] for o in x.get("Contents", [])]
        if not x["IsTruncated"]:
            break
        kw = {"ContinuationToken": x["NextContinuationToken"]}
    check("v2 pages", pages == sorted(keys), str(pages))
    pages = []
    marker = ""
    while True:
        x = r.list_objects(Bucket=B, Prefix=P + "l/", MaxKeys=2, Marker=marker)
        pages += [o["Key"] for o in x.get("Contents", [])]
        if not x["IsTruncated"]:
            break
        marker = x.get("NextMarker") or x["Contents"][-1]["Key"]
    check("v1 pages", pages == sorted(keys), str(pages))
    # Never versioned: every object is its version null.
    v = r.list_object_versions(Bucket=B, Prefix=P + "l/")
    check(
        "list object versions",
        [o["Key"] for o in v["Versions"]] == sorted(keys) and all(o["VersionId"] == "null" for o in v["Versions"]),
        str(v.get("Versions")),
    )
    check("version null", r.get_object(Bucket=B, Key=P + "l/c", VersionId="null")["Body"].read() == b"1")
    check(
        "other versions refused",
        code_of(lambda: r.get_object(Bucket=B, Key=P + "l/c", VersionId="3HL4kqtJlcpXroDTDmJ")) == "InvalidArgument",
    )
    x = r.list_objects_v2(Bucket=B, Prefix=P + "l/", StartAfter=P + "l/a0")
    check("start-after", [o["Key"] for o in x["Contents"]] == [k for k in sorted(keys) if k > P + "l/a0"])
    pg = r.get_paginator("list_objects_v2")
    allk = [o["Key"] for page in pg.paginate(Bucket=B, Prefix=P, PaginationConfig={"PageSize": 4}) for o in page.get("Contents", [])]
    check("paginator over everything", allk == sorted(allk) and len(allk) == len(set(allk)))

    # Directory objects.
    w.put_object(Bucket=B, Key=P + "dirobj/", Body=b"")
    x = r.list_objects_v2(Bucket=B, Prefix=P + "dirobj/")
    check("directory object listed", [o["Key"] for o in x["Contents"]] == [P + "dirobj/"])
    check("directory object read", r.head_object(Bucket=B, Key=P + "dirobj/")["ContentLength"] == 0)
    w.delete_object(Bucket=B, Key=P + "dirobj/")
    check("directory object deleted", "Contents" not in r.list_objects_v2(Bucket=B, Prefix=P + "dirobj/"))

    # Copies.
    c = w.copy_object(Bucket=B, Key=P + "copy", CopySource={"Bucket": B, "Key": P + "obj.bin"})
    check("copy etag", c["CopyObjectResult"]["ETag"] == put["ETag"])
    g = r.get_object(Bucket=B, Key=P + "copy")
    check("copy keeps metadata", g["Body"].read() == body and g["Metadata"]["color"] == "blue")
    w.copy_object(
        Bucket=B,
        Key=P + "copy2",
        CopySource={"Bucket": B, "Key": P + "obj.bin"},
        MetadataDirective="REPLACE",
        Metadata={"color": "red"},
        ContentType="text/plain",
    )
    g = r.head_object(Bucket=B, Key=P + "copy2")
    check("copy replaces metadata", g["Metadata"] == {"color": "red"} and g["ContentType"] == "text/plain")
    check(
        "copy onto itself unchanged refused",
        code_of(lambda: w.copy_object(Bucket=B, Key=P + "copy", CopySource={"Bucket": B, "Key": P + "copy"}))
        == "InvalidRequest",
    )

    # Checksums, checked by the client on the way back.
    for algo in ["CRC32", "CRC32C", "CRC64NVME", "SHA1", "SHA256"]:
        data = os.urandom(70_000)
        w.put_object(Bucket=B, Key=P + "sum-" + algo, Body=data, ChecksumAlgorithm=algo)
        g = r.get_object(Bucket=B, Key=P + "sum-" + algo, ChecksumMode="ENABLED")
        check(f"checksum {algo}", g["Body"].read() == data and ("Checksum" + algo) in g, str(g.keys()))
    check(
        "bad content-md5 refused",
        code_of(lambda: w.put_object(Bucket=B, Key=P + "bad", Body=b"abc", ContentMD5="AAAAAAAAAAAAAAAAAAAAAA=="))
        == "BadDigest",
    )

    # Multipart: parts through different endpoints, completed through
    # the last.
    parts_data = [os.urandom(5 << 20), os.urandom(5 << 20), os.urandom(1 << 20)]
    up = w.create_multipart_upload(Bucket=B, Key=P + "mp", Metadata={"m": "p"})
    uid = up["UploadId"]
    ups = r.list_multipart_uploads(Bucket=B, Prefix=P)
    check("upload listed", any(u["UploadId"] == uid for u in ups.get("Uploads", [])))
    etags = []
    for i, d in enumerate(parts_data):
        c = cs[i % len(cs)]
        etags.append(c.upload_part(Bucket=B, Key=P + "mp", UploadId=uid, PartNumber=i + 1, Body=d)["ETag"])
    lp = r.list_parts(Bucket=B, Key=P + "mp", UploadId=uid)
    check("parts listed", [p["ETag"] for p in lp["Parts"]] == etags)
    check(
        "small middle part refused",
        code_of(
            lambda: r.complete_multipart_upload(
                Bucket=B,
                Key=P + "mp",
                UploadId=uid,
                MultipartUpload={"Parts": [{"PartNumber": 3, "ETag": etags[2]}, {"PartNumber": 4, "ETag": etags[2]}]},
            )
        )
        in ("InvalidPart", "EntityTooSmall"),
    )
    done = r.complete_multipart_upload(
        Bucket=B,
        Key=P + "mp",
        UploadId=uid,
        MultipartUpload={"Parts": [{"PartNumber": i + 1, "ETag": e} for i, e in enumerate(etags)]},
    )
    whole = b"".join(parts_data)
    want = hashlib.md5(b"".join(hashlib.md5(d).digest() for d in parts_data)).hexdigest() + "-3"
    check("multipart etag", done["ETag"] == f'"{want}"', done["ETag"])
    g = w.get_object(Bucket=B, Key=P + "mp")
    check("multipart data and metadata", g["Body"].read() == whole and g["Metadata"] == {"m": "p"})
    check("upload gone", code_of(lambda: r.list_parts(Bucket=B, Key=P + "mp", UploadId=uid)) == "NoSuchUpload")
    again = r.complete_multipart_upload(
        Bucket=B,
        Key=P + "mp",
        UploadId=uid,
        MultipartUpload={"Parts": [{"PartNumber": i + 1, "ETag": e} for i, e in enumerate(etags)]},
    )
    check("a retried complete gets the same answer", again["ETag"] == done["ETag"], again["ETag"])
    g = r.get_object(Bucket=B, Key=P + "mp", PartNumber=2)
    check(
        "read one part",
        g["Body"].read() == parts_data[1] and g["PartsCount"] == 3,
        str(g.get("ContentRange")),
    )
    up2 = w.create_multipart_upload(Bucket=B, Key=P + "aborted")["UploadId"]
    w.upload_part(Bucket=B, Key=P + "aborted", UploadId=up2, PartNumber=1, Body=b"x")
    r.abort_multipart_upload(Bucket=B, Key=P + "aborted", UploadId=up2)
    check("abort", code_of(lambda: w.list_parts(Bucket=B, Key=P + "aborted", UploadId=up2)) == "NoSuchUpload")
    # Part copy.
    up3 = w.create_multipart_upload(Bucket=B, Key=P + "pc")["UploadId"]
    e1 = w.upload_part_copy(
        Bucket=B, Key=P + "pc", UploadId=up3, PartNumber=1, CopySource={"Bucket": B, "Key": P + "mp"},
        CopySourceRange=f"bytes=0-{(5 << 20) - 1}",
    )["CopyPartResult"]["ETag"]
    e2 = w.upload_part_copy(
        Bucket=B, Key=P + "pc", UploadId=up3, PartNumber=2, CopySource={"Bucket": B, "Key": P + "obj.bin"}
    )["CopyPartResult"]["ETag"]
    r.complete_multipart_upload(
        Bucket=B, Key=P + "pc", UploadId=up3,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": e1}, {"PartNumber": 2, "ETag": e2}]},
    )
    check("upload part copy", r.get_object(Bucket=B, Key=P + "pc")["Body"].read() == whole[: 5 << 20] + body)
    # boto3's managed transfer: parallel parts, its default checksums.
    big = os.urandom(24 << 20)
    tc = TransferConfig(multipart_threshold=8 << 20, multipart_chunksize=8 << 20, max_concurrency=4)
    w.upload_fileobj(io.BytesIO(big), B, P + "big", Config=tc)
    out = io.BytesIO()
    r.download_fileobj(B, P + "big", out, Config=tc)
    check("managed transfer", out.getvalue() == big)

    # Presigned URLs: boto3's default (Signature Version 2 in us-east-1)
    # and Version 4.
    ctx = None
    if ARGS.insecure:
        import ssl

        ctx = ssl._create_unverified_context()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
    for sv, rc, wc in [
        ("default", r, w),
        ("s3v4", client(ARGS.endpoints[-1], signature_version="s3v4"), client(ARGS.endpoints[0], signature_version="s3v4")),
    ]:
        url = rc.generate_presigned_url("get_object", Params={"Bucket": B, "Key": P + "obj.bin"}, ExpiresIn=300)
        check(f"presigned get ({sv})", opener.open(url).read() == body, url)
        url = wc.generate_presigned_url("put_object", Params={"Bucket": B, "Key": P + "presigned"}, ExpiresIn=300)
        # urllib would add a Content-Type, which Version 2 signs.
        req = urllib.request.Request(url, data=sv.encode(), method="PUT", headers={"Content-Type": ""})
        opener.open(req).read()
        check(f"presigned put ({sv})", r.get_object(Bucket=B, Key=P + "presigned")["Body"].read() == sv.encode())
    # Signature Version 2 in the header.
    v2 = client(ARGS.endpoints[0], signature_version="s3")
    v2.put_object(Bucket=B, Key=P + "v2 obj", Body=b"v2", ContentType="text/x-v2")
    check("v2 put and get", v2.get_object(Bucket=B, Key=P + "v2 obj")["Body"].read() == b"v2")
    check("v2 list", P + "v2 obj" in [o["Key"] for o in v2.list_objects(Bucket=B, Prefix=P + "v2")["Contents"]])

    # Authentication.
    bad = client(ARGS.endpoints[0], access="AKIANOSUCHKEY0000000", secret="x" * 40)
    check("unknown access key", code_of(lambda: bad.list_buckets()) == "InvalidAccessKeyId")
    bad = client(ARGS.endpoints[0], secret="y" * 40)
    check("wrong secret", code_of(lambda: bad.list_buckets()) == "SignatureDoesNotMatch")
    check("list buckets", B in [b["Name"] for b in w.list_buckets()["Buckets"]])
    if ARGS.other:
        ak, sk = ARGS.other.split(":", 1)
        o = client(ARGS.endpoints[-1], access=ak, secret=sk)
        check("other account refused", code_of(lambda: o.get_object(Bucket=B, Key=P + "obj.bin")) == "AccessDenied")
        check("other account sees no bucket", B not in [b["Name"] for b in o.list_buckets()["Buckets"]])

    # POSIX both ways.
    if ARGS.posix:
        path = os.path.join(ARGS.posix, P, "obj.bin")
        check("object is a file", open(path, "rb").read() == body)
        fp = os.path.join(ARGS.posix, P, "posix-file")
        with open(fp, "wb") as f:
            f.write(b"written through POSIX")
        g = r.get_object(Bucket=B, Key=P + "posix-file")
        check("file is an object", g["Body"].read() == b"written through POSIX")
        with open(path, "r+b") as f:
            f.write(b"CHANGED")
        h = r.head_object(Bucket=B, Key=P + "obj.bin")
        check("a POSIX change changes the etag", h["ETag"] != put["ETag"], h["ETag"])
        check("prune keeps used directories", os.path.isdir(os.path.join(ARGS.posix, P, "l", "a")))

    # Deletes, one and many; emptied directories go.
    w.delete_object(Bucket=B, Key=P + "l/a/c/d")
    check("delete", code_of(lambda: r.head_object(Bucket=B, Key=P + "l/a/c/d")) == "404")
    if ARGS.posix:
        check("emptied directory removed", not os.path.exists(os.path.join(ARGS.posix, P, "l", "a", "c")))
    w.delete_object(Bucket=B, Key=P + "never-existed")
    check("delete of a missing key succeeds", True)
    allk = [o["Key"] for page in r.get_paginator("list_objects_v2").paginate(Bucket=B, Prefix=P) for o in page.get("Contents", [])]
    for i in range(0, len(allk), 1000):
        res = w.delete_objects(Bucket=B, Delete={"Objects": [{"Key": k} for k in allk[i : i + 1000]]})
        check("delete objects", not res.get("Errors"), str(res.get("Errors")))
    check("prefix empty", "Contents" not in r.list_objects_v2(Bucket=B, Prefix=P))
    if ARGS.posix:
        check("emptied directories removed", not os.path.exists(os.path.join(ARGS.posix, P)))

    if ARGS.create:
        nb = ARGS.create
        w.create_bucket(Bucket=nb)
        check("create bucket", nb in [b["Name"] for b in w.list_buckets()["Buckets"]])
        eventually("new bucket on every node", lambda: all(nb in [b["Name"] for b in c.list_buckets()["Buckets"]] for c in cs))
        # us-east-1: creating one's own bucket again succeeds.
        check("create again", code_of(lambda: w.create_bucket(Bucket=nb)) in (None, "BucketAlreadyOwnedByYou"))
        names = []
        kw = {}
        while True:
            x = w.list_buckets(MaxBuckets=1, **kw)
            names += [b["Name"] for b in x["Buckets"]]
            if "ContinuationToken" not in x:
                break
            kw = {"ContinuationToken": x["ContinuationToken"]}
        check("list buckets in pages", names == sorted(b["Name"] for b in w.list_buckets()["Buckets"]), str(names))
        w.put_object(Bucket=nb, Key="k", Body=b"v")
        check("new bucket works", r.get_object(Bucket=nb, Key="k")["Body"].read() == b"v")
        check("delete non-empty bucket refused", code_of(lambda: w.delete_bucket(Bucket=nb)) == "BucketNotEmpty")
        w.delete_object(Bucket=nb, Key="k")
        w.delete_bucket(Bucket=nb)
        check("delete bucket", nb not in [b["Name"] for b in w.list_buckets()["Buckets"]])
        eventually("bucket gone on every node", lambda: all(nb not in [b["Name"] for b in c.list_buckets()["Buckets"]] for c in cs))
        check("bad bucket name", code_of(lambda: w.create_bucket(Bucket="Bad_Name")) == "InvalidBucketName")

    print(f"s3check: {N} checks passed", flush=True)


if __name__ == "__main__":
    main()
