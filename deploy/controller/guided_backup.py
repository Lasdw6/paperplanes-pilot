"""The guided backup namespace is shared by servers of one Console account."""
import re

RETENTION_DAYS = 7
PREFIX = "paperplanes"
CLEANUP_RUNTIME_COMMIT = "7cb48b9e9996546c79d41b5acb25846b0a937b5f"
BUCKET_NAME = r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]"
CREATE_BUCKET = "create-backup-bucket"
ACCOUNT_ID = r"[A-Za-z0-9_-]{1,128}"
# "emptying" makes no new copies, but sandboxes that are in S3 can still wake and are cleaned up.
SLEEP_STORAGE = ("on", "off", "emptying")


def namespace(account):
    return f"{PREFIX}/hosted/{account}/v1/"


def backup_settings(bucket, account, region, *, backups=True, sleep="off"):
    if (not re.fullmatch(BUCKET_NAME, bucket) or not re.fullmatch(ACCOUNT_ID, account)
            or not re.fullmatch(r"[a-z]{2}-[a-z]+-[0-9]", region)):
        raise ValueError("backup storage does not match the guided setup")
    if sleep not in SLEEP_STORAGE or not backups and sleep == "off":
        raise ValueError("the sandbox storage has no use")
    return {"bucket": bucket, "account": account, "region": region,
            **({} if backups else {"backups": False}), **({} if sleep == "off" else {"sleep": sleep})}


def cleanup_environment(settings, home):
    """The cleanup role's own AWS session, kept apart from every other role of the manager."""
    profile = home / "aws-config"
    profile.write_text("[default]\nrole_arn = " + settings["role"] + "\ncredential_source = Ec2InstanceMetadata\n",
                       encoding="ascii")
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(home), "TMPDIR": str(home), "AWS_CONFIG_FILE": str(profile),
        "AWS_REGION": settings["region"], "AWS_DEFAULT_REGION": settings["region"], "AWS_RETRY_MODE": "standard",
    }


def review_backup(settings):
    if settings and settings.get("backups") is not False:
        return {"bucket": settings["bucket"], "retention_days": RETENTION_DAYS,
                **({"cleanup_manager": True} if settings.get("cleanup_manager") else {})}
    return None


def review_sleep_storage(settings):
    """What the owner approves about sleeping sandboxes in S3."""
    if settings and settings.get("sleep"):
        return {"bucket": settings["bucket"], "copies": settings["sleep"] == "on"}
    return None
