#!/usr/bin/env python3
import boto3
from botocore.exceptions import ClientError
import json
import sys

# 1. Define check_versioning function. Returns a tuple with status, None if no error. Returns Error, error description otherwise.
def check_versioning(s3_client, bucket_name: str) -> tuple[str, str | None]:
    try:
        resp = s3_client.get_bucket_versioning(Bucket=bucket_name)
        status = resp.get("Status", "Disabled")
        return status, None
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "Unknown")
        return "Error", f"{code}: {e}"

# 2. Define check_encryption function. Returns tuple with Enabled/Disabled, None if no error. Returns Error, Error otherwise. 
# NOTE: get_bucket_encryption returns "ServerSideEncryptionConfigurationNotFoundError" if encryption not enabled.
def check_encryption(s3_client, bucket_name: str) -> tuple [str, str | None]:
    try:    
        s3_client.get_bucket_encryption(Bucket=bucket_name)
        return "Enabled", None
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "Unknown")
        if code == "ServerSideEncryptionConfigurationNotFoundError":
            return "Disabled", None
        return "Error", f"{code}: {e}"

# 3. define check_public_access_block. Returns a tuple Enabled/Disabled, None if no error. Returns Error, error description otherwise.
# NOTE: get_public_access_block() returns "NoSuchPublicAccessBlockConfiguration" error if Disabled. 
def check_public_access_block(s3_client, bucket_name: str) -> tuple [str, str | None]:
    try:
        resp = s3_client.get_public_access_block(Bucket=bucket_name)
        config = resp.get('PublicAccessBlockConfiguration') or {}
        all_enabled = all(
            config.get(k, False)
            for k in (
                "BlockPublicAcls",
                "IgnorePublicAcls",
                "BlockPublicPolicy",
                "RestrictPublicBuckets",
            )
        )
        any_enabled = any(
            config.get(k, False)
            for k in (
                "BlockPublicAcls",
                "IgnorePublicAcls",
                "BlockPublicPolicy",
                "RestrictPublicBuckets",
            )
        )
        if all_enabled:
            return "Enabled", None
        elif any_enabled:
            return "Partial", None
        else:
            return "Disabled", None
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "Unknown")
        if code == "NoSuchPublicAccessBlockConfiguration":
            return "Disabled", None
        return "Error", f"{code}: {e}"

# 4. define audit_bucket. Returns a the audit report as a dictionary.
def audit_buckets(s3_client) -> dict:
    try:
        response = s3_client.list_buckets()
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "Unknown")
        return {
            "passed": False,
            "fatal_error": f"{code}: {e}",
            "summary": {"total": 0, "compliant": 0, "non_compliant": 0, "errors": 1},
            "buckets": [],
        }
    
    results = []
    compliant_count = 0
    non_compliant_count = 0
    error_count = 0

    for bucket in response.get("Buckets", []):
        name = bucket["Name"]
        versioning, v_err = check_versioning(s3_client, name)
        encryption, e_err = check_encryption(s3_client, name)
        public_access_block, p_err = check_public_access_block(s3_client, name)

        errors = [err for err in (v_err, e_err, p_err) if err]
        has_error = len(errors) > 0
        is_compliant = (not has_error) and (versioning == "Enabled") and (encryption == "Enabled") and (public_access_block == "Enabled")

        if has_error:
            error_count += 1
        elif is_compliant:
            compliant_count += 1
        else:
            non_compliant_count += 1

        results.append({
            "name": name,
            "versioning": versioning,
            "encryption": encryption,
            "public_access_block": public_access_block,
            "compliant": is_compliant,
            "errors": errors,
        })

    passed = (non_compliant_count == 0) and (error_count == 0)

    return {
        "passed": passed,
        "fatal_error": None,
        "summary": {
            "total": len(results),
            "compliant": compliant_count,
            "non_compliant": non_compliant_count,
            "errors": error_count,
        },
        "buckets": results,
    }

def main() -> int:
    # 1. Start session
    session = boto3.Session(profile_name="pietrocorp-management")
    s3 = session.client("s3")

    # 2. Main login
    report = audit_buckets(s3)
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1

if __name__ == "__main__":
    sys.exit(main())
        

