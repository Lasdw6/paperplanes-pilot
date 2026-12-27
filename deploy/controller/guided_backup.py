"""The guided backup namespace is shared by servers of one Console account."""
import re

RETENTION_DAYS = 7
PREFIX = "paperplanes"
CLEANUP_RUNTIME_COMMIT = "9e06893a2c9ae812b9bb358b06fe6a935727ccda"
BUCKET_NAME = r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]"
CREATE_BUCKET = "create-backup-bucket"
ACCOUNT_ID = r"[A-Za-z0-9_-]{1,128}"


def backup_settings(bucket, account, region):
    if (not re.fullmatch(BUCKET_NAME, bucket) or not re.fullmatch(ACCOUNT_ID, account)
            or not re.fullmatch(r"[a-z]{2}-[a-z]+-[0-9]", region)):
        raise ValueError("backup storage does not match the guided setup")
    return {"bucket": bucket, "account": account, "region": region}


def review_backup(settings):
    if settings:
        return {"bucket": settings["bucket"], "retention_days": RETENTION_DAYS,
                **({"cleanup_manager": True} if settings.get("cleanup_manager") else {})}
    return None
