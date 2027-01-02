"""The guided backup namespace is shared by servers of one Console account."""
import re

RETENTION_DAYS = 7
PREFIX = "paperplanes"
CLEANUP_RUNTIME_COMMIT = "215920e1048e85be8cf00396eb9db32b7dc9ed6b"
BUCKET_NAME = r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]"
CREATE_BUCKET = "create-backup-bucket"
ACCOUNT_ID = r"[A-Za-z0-9_-]{1,128}"
# Only says whether servers may make new copies. Sandboxes that are in S3 can wake and are cleaned up either way.
SLEEP_STORAGE = ("on", "off")


def namespace(account):
    return f"{PREFIX}/hosted/{account}/v1/"


def backup_settings(bucket, account, region, *, backups=True, sleep="off"):
    if (not re.fullmatch(BUCKET_NAME, bucket) or not re.fullmatch(ACCOUNT_ID, account)
            or not re.fullmatch(r"[a-z]{2}-[a-z]+-[0-9]", region)):
        raise ValueError("backup storage does not match the guided setup")
    if sleep not in SLEEP_STORAGE:
        raise ValueError("unknown setting for sleeping sandboxes")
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


def backups_on(settings):
    """The storage alone doesn't say this. It is also there for sleeping sandboxes."""
    return bool(settings) and settings.get("backups") is not False


def review_backup(settings):
    if backups_on(settings):
        return {"bucket": settings["bucket"], "retention_days": RETENTION_DAYS,
                **({"cleanup_manager": True} if settings.get("cleanup_manager") else {})}
    return None


def review_sleep_storage(settings):
    """What the owner approves about sleeping sandboxes in S3."""
    if settings and settings.get("sleep") == "on":
        return {"bucket": settings["bucket"], "copies": True}
    return None
