# Detection document helpers: build_detection(...) shapes records before storage (never raw secrets).
import uuid
from datetime import datetime, timezone

try:
    from detector.aggregator import severity as _severity
except ImportError:  # allows `python app/models.py` direct execution
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from detector.aggregator import severity as _severity


def build_detection(
    file_name,
    secret_type,
    detection_method,
    masked_sample,
    line_number=None,
    file_path=None,
    developer_name="unknown",
    repository_name="unknown",
    status="blocked",
):
    """Build a detection document ready for storage. masked_sample must never be the raw secret."""
    return {
        "detectionId": str(uuid.uuid4()),
        "fileName": file_name,
        "filePath": file_path or file_name,
        "secretType": secret_type,
        "detectionMethod": detection_method,
        "severity": _severity(secret_type),
        "status": status,
        "timestamp": datetime.now(timezone.utc),
        "developerName": developer_name,
        "repositoryName": repository_name,
        "lineNumber": line_number,
        "maskedSample": masked_sample,
    }


if __name__ == "__main__":
    import json

    doc = build_detection(
        file_name="config.py",
        secret_type="AWS Access Key",
        detection_method="regex",
        masked_sample="AK****************LE",
        line_number=42,
        developer_name="alice",
        repository_name="payments-api",
    )
    print(json.dumps(doc, default=str, indent=2))
