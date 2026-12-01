"""Check registry. Add your check list here (one line per module) so the runner picks it up."""

from .detect import DETECT_CHECKS
from .encryption import ENCRYPTION_CHECKS
from .identity import IDENTITY_CHECKS
from .kms import KMS_CHECKS
from .s3 import S3_CHECKS
from .secrets import SECRET_CHECKS
from .transit import TRANSIT_CHECKS

ALL_CHECKS = [
    *S3_CHECKS,
    *KMS_CHECKS,
    *IDENTITY_CHECKS,
    *ENCRYPTION_CHECKS,
    *TRANSIT_CHECKS,
    *SECRET_CHECKS,
    *DETECT_CHECKS,
]
CHECKS_BY_ID = {c.id: c for c in ALL_CHECKS}

if len(CHECKS_BY_ID) != len(ALL_CHECKS):
    raise RuntimeError("duplicate check id in the registry")
