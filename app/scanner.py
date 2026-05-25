import boto3
import uuid
import os
from datetime import datetime
from dotenv import load_dotenv
from models import MisconfigurationFinding, ScanReport, Severity

# Load environment variables from .env file
load_dotenv()

# ──────────────────────────────────────────────
# HELPER: Create a boto3 client pointing at LocalStack
# ──────────────────────────────────────────────

def get_boto3_client(service: str):
    """
    Creates and returns a boto3 client for a given AWS service.
    Points to LocalStack instead of real AWS using the endpoint_url.
    """
    return boto3.client(
        service,
        endpoint_url=os.getenv("LOCALSTACK_ENDPOINT", "http://localhost:4566"),
        aws_access_key_id=os.getenv("AWS_ACCESS_KEY_ID", "test"),
        aws_secret_access_key=os.getenv("AWS_SECRET_ACCESS_KEY", "test"),
        region_name=os.getenv("AWS_DEFAULT_REGION", "us-east-1"),
    )


# ──────────────────────────────────────────────
# SETUP: Create fake misconfigured resources in LocalStack
# so the scanner actually has something to find
# ──────────────────────────────────────────────

def setup_test_resources():
    """
    Creates intentionally misconfigured AWS resources in LocalStack.
    This simulates what a real vulnerable AWS environment might look like.
    In production you would skip this and scan real resources.
    """

    # --- S3: Create a public bucket ---
    s3 = get_boto3_client("s3")
    try:
        s3.create_bucket(Bucket="public-test-bucket")
        # Set the bucket ACL to public-read (this is the misconfiguration)
        s3.put_bucket_acl(Bucket="public-test-bucket", ACL="public-read")
        print("[SETUP] Created public S3 bucket: public-test-bucket")
    except Exception as e:
        print(f"[SETUP] S3 bucket may already exist: {e}")

    # --- IAM: Create a user with no MFA ---
    iam = get_boto3_client("iam")
    try:
        iam.create_user(UserName="no-mfa-user")
        print("[SETUP] Created IAM user with no MFA: no-mfa-user")
    except Exception as e:
        print(f"[SETUP] IAM user may already exist: {e}")

    # --- EC2: Create a security group open to the world on port 22 (SSH) ---
    ec2 = get_boto3_client("ec2")
    try:
        sg = ec2.create_security_group(
            GroupName="open-ssh-sg",
            Description="Security group with SSH open to the world"
        )
        sg_id = sg["GroupId"]
        # Allow all inbound traffic on port 22 from anywhere (0.0.0.0/0)
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        )
        print(f"[SETUP] Created open SSH security group: {sg_id}")
    except Exception as e:
        print(f"[SETUP] Security group may already exist: {e}")


# ──────────────────────────────────────────────
# CHECK 1: S3 Buckets with Public Access
# ──────────────────────────────────────────────

def check_s3_public_buckets() -> list[MisconfigurationFinding]:
    """
    Lists all S3 buckets and checks if any have a public-read or
    public-read-write ACL. Returns a list of findings.
    """
    findings = []
    s3 = get_boto3_client("s3")

    # Get all buckets in the account
    response = s3.list_buckets()
    buckets = response.get("Buckets", [])

    for bucket in buckets:
        bucket_name = bucket["Name"]
        try:
            # Get the ACL for this bucket
            acl_response = s3.get_bucket_acl(Bucket=bucket_name)
            grants = acl_response.get("Grants", [])

            for grant in grants:
                grantee = grant.get("Grantee", {})
                permission = grant.get("Permission", "")

                # Check if the grantee is everyone (public access)
                # AllUsers URI means the bucket is publicly accessible
                is_public = (
                    grantee.get("URI") == "http://acs.amazonaws.com/groups/global/AllUsers"
                )

                if is_public and permission in ("READ", "FULL_CONTROL"):
                    findings.append(
                        MisconfigurationFinding(
                            resource_type="S3 Bucket",
                            resource_name=bucket_name,
                            resource_description=(
                                f"S3 bucket '{bucket_name}' is publicly accessible. "
                                f"Permission granted: {permission}. "
                                "Anyone on the internet can read the contents of this bucket."
                            ),
                            severity=Severity.HIGH,
                            mitigation=(
                                "Remove public ACL from the bucket. Enable S3 Block Public Access "
                                "settings at the account level to prevent future misconfigurations."
                            ),
                        )
                    )
        except Exception as e:
            print(f"[SCANNER] Could not check ACL for bucket {bucket_name}: {e}")

    return findings


# ──────────────────────────────────────────────
# CHECK 2: IAM Users Without MFA
# ──────────────────────────────────────────────

def check_iam_no_mfa() -> list[MisconfigurationFinding]:
    """
    Lists all IAM users and checks if any have no MFA devices attached.
    An IAM user without MFA is a significant security risk because
    a stolen password alone is enough to compromise the account.
    """
    findings = []
    iam = get_boto3_client("iam")

    # Get all IAM users
    response = iam.list_users()
    users = response.get("Users", [])

    for user in users:
        username = user["UserName"]
        try:
            # Get MFA devices for this user
            mfa_response = iam.list_mfa_devices(UserName=username)
            mfa_devices = mfa_response.get("MFADevices", [])

            # If the list is empty the user has no MFA configured
            if not mfa_devices:
                findings.append(
                    MisconfigurationFinding(
                        resource_type="IAM User",
                        resource_name=username,
                        resource_description=(
                            f"IAM user '{username}' does not have MFA enabled. "
                            "Without MFA, a compromised password gives full account access."
                        ),
                        severity=Severity.HIGH,
                        mitigation=(
                            "Enable MFA for this IAM user immediately. "
                            "Consider enforcing MFA across the entire account using an IAM policy."
                        ),
                    )
                )
        except Exception as e:
            print(f"[SCANNER] Could not check MFA for user {username}: {e}")

    return findings


# ──────────────────────────────────────────────
# CHECK 3: Security Groups With Open SSH or RDP
# ──────────────────────────────────────────────

def check_open_security_groups() -> list[MisconfigurationFinding]:
    """
    Lists all EC2 security groups and checks if any allow inbound
    SSH (port 22) or RDP (port 3389) from anywhere on the internet (0.0.0.0/0).
    This is one of the most common and dangerous misconfigurations in AWS.
    """
    findings = []
    ec2 = get_boto3_client("ec2")

    # Get all security groups
    response = ec2.describe_security_groups()
    security_groups = response.get("SecurityGroups", [])

    # Ports we consider dangerous if open to the world
    dangerous_ports = {22: "SSH", 3389: "RDP"}

    for sg in security_groups:
        sg_id = sg["GroupId"]
        sg_name = sg.get("GroupName", sg_id)
        ip_permissions = sg.get("IpPermissions", [])

        for permission in ip_permissions:
            from_port = permission.get("FromPort", 0)
            to_port = permission.get("ToPort", 0)
            ip_ranges = permission.get("IpRanges", [])

            # Check if this rule covers any of our dangerous ports
            for port, protocol_name in dangerous_ports.items():
                port_is_open = from_port <= port <= to_port

                # Check if the rule allows traffic from anywhere
                open_to_world = any(
                    r.get("CidrIp") == "0.0.0.0/0" for r in ip_ranges
                )

                if port_is_open and open_to_world:
                    findings.append(
                        MisconfigurationFinding(
                            resource_type="EC2 Security Group",
                            resource_name=f"{sg_name} ({sg_id})",
                            resource_description=(
                                f"Security group '{sg_name}' allows inbound {protocol_name} "
                                f"(port {port}) from anywhere on the internet (0.0.0.0/0). "
                                "This exposes the resource to brute force and exploitation attacks."
                            ),
                            severity=Severity.HIGH,
                            mitigation=(
                                f"Restrict inbound {protocol_name} access to specific trusted IP ranges. "
                                "Never allow 0.0.0.0/0 on administrative ports. "
                                "Consider using AWS Systems Manager Session Manager instead of SSH."
                            ),
                        )
                    )

    return findings


# ──────────────────────────────────────────────
# MAIN: Run all checks and return a ScanReport
# ──────────────────────────────────────────────

def run_scan() -> ScanReport:
    """
    Orchestrates the full scan. Runs all three checks,
    combines the findings, and returns a structured ScanReport.
    """
    print("[SCANNER] Starting scan...")

    # Run all three checks
    s3_findings = check_s3_public_buckets()
    iam_findings = check_iam_no_mfa()
    sg_findings = check_open_security_groups()

    # Combine all findings into one list
    all_findings = s3_findings + iam_findings + sg_findings

    print(f"[SCANNER] Scan complete. Found {len(all_findings)} misconfiguration(s).")

    # Build and return the report
    return ScanReport(
        scan_id=str(uuid.uuid4()),
        timestamp=datetime.utcnow(),
        scan_target="LocalStack (Development Environment)",
        findings=all_findings,
        total_findings=len(all_findings),
    )

if __name__ == "__main__":
    setup_test_resources()
    report = run_scan()
    print(report.model_dump_json(indent=2))