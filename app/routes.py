# REST API endpoints (Blueprint): /api/scan, /api/detections, /api/stats/*.
from datetime import datetime

from flask import Blueprint, jsonify, request
from pymongo.errors import PyMongoError

from app import database
from app.models import build_detection
from detector.scanner import scan_text

api_bp = Blueprint("api", __name__, url_prefix="/api")


@api_bp.post("/scan")
def scan():
    """Scan raw text for secrets, log any findings, and return them."""
    body = request.get_json(silent=True) or {}
    text = body.get("text")
    if not isinstance(text, str):
        return jsonify({"error": "'text' (string) is required"}), 400

    findings = scan_text(text, filename=body.get("fileName", "<scan>"))

    try:
        for finding in findings:
            doc = build_detection(
                file_name=finding["file"],
                secret_type=finding["type"],
                detection_method=finding["method"],
                masked_sample=finding["masked_sample"],
                line_number=finding["line"],
                developer_name=body.get("developerName", "unknown"),
                repository_name=body.get("repositoryName", "unknown"),
            )
            database.insert_detection(doc)
            finding["detectionId"] = doc["detectionId"]
    except PyMongoError as exc:
        return jsonify({"error": f"database unavailable: {exc}", "findings": findings}), 503

    return jsonify({"findings": findings}), 200


@api_bp.post("/detections")
def create_detection():
    """Create one or more detection records. Accepts a single detection body
    or {"findings": [...]} (the shape the pre-commit hook posts)."""
    body = request.get_json(silent=True) or {}
    findings = body.get("findings") or [body]

    if not findings:
        return jsonify({"error": "no findings to record"}), 400

    inserted_ids = []
    try:
        for f in findings:
            secret_type = f.get("type") or f.get("secretType")
            masked_sample = f.get("maskedSample") or f.get("masked_sample")
            if not secret_type or not masked_sample:
                return jsonify({"error": "each finding needs a secret type and a masked sample"}), 400

            doc = build_detection(
                file_name=f.get("file") or f.get("fileName", "unknown"),
                secret_type=secret_type,
                detection_method=f.get("method") or f.get("detectionMethod", "regex"),
                masked_sample=masked_sample,
                line_number=f.get("line") or f.get("lineNumber"),
                developer_name=f.get("developerName", body.get("developerName", "unknown")),
                repository_name=f.get("repositoryName", body.get("repositoryName", "unknown")),
            )
            database.insert_detection(doc)
            inserted_ids.append(doc["detectionId"])
    except PyMongoError as exc:
        return jsonify({"error": f"database unavailable: {exc}"}), 503

    if len(inserted_ids) == 1:
        return jsonify({"detectionId": inserted_ids[0], "status": "blocked"}), 201
    return jsonify({"detectionIds": inserted_ids, "status": "blocked"}), 201


@api_bp.get("/detections")
def get_detections():
    """List detections, paginated and filterable by ?type&severity&search."""
    page = request.args.get("page", default=1, type=int)
    limit = request.args.get("limit", default=20, type=int)

    filters = {}
    secret_type = request.args.get("type")
    severity = request.args.get("severity")
    search = request.args.get("search")
    if secret_type:
        filters["secretType"] = secret_type
    if severity:
        filters["severity"] = severity
    if search:
        filters["$or"] = [
            {"fileName": {"$regex": search, "$options": "i"}},
            {"maskedSample": {"$regex": search, "$options": "i"}},
        ]

    try:
        results = database.list_detections(filters=filters, page=page, limit=limit)
    except PyMongoError as exc:
        return jsonify({"error": f"database unavailable: {exc}"}), 503

    return jsonify(results), 200


@api_bp.get("/detections/<detection_id>")
def get_detection(detection_id):
    """Fetch a single detection by its detectionId."""
    try:
        doc = database.detections.find_one({"detectionId": detection_id}, {"_id": 0})
    except PyMongoError as exc:
        return jsonify({"error": f"database unavailable: {exc}"}), 503

    if not doc:
        return jsonify({"error": "detection not found"}), 404
    return jsonify(doc), 200


@api_bp.get("/stats/summary")
def get_stats_summary():
    """Return total count plus breakdowns by severity and secret type."""
    try:
        return jsonify(database.stats_summary()), 200
    except PyMongoError as exc:
        return jsonify({"error": f"database unavailable: {exc}"}), 503


@api_bp.get("/stats/trends")
def get_stats_trends():
    """Return detection counts over time, optionally bounded by ?from&to (ISO dates)."""
    raw_from = request.args.get("from")
    raw_to = request.args.get("to")
    try:
        date_from = datetime.fromisoformat(raw_from) if raw_from else None
        date_to = datetime.fromisoformat(raw_to) if raw_to else None
    except ValueError:
        return jsonify({"error": "'from'/'to' must be ISO date strings"}), 400

    try:
        return jsonify(database.stats_trends(date_from, date_to)), 200
    except PyMongoError as exc:
        return jsonify({"error": f"database unavailable: {exc}"}), 503


@api_bp.patch("/detections/<detection_id>")
def update_detection(detection_id):
    """Update a detection's status (e.g., resolve or allowlist it)."""
    body = request.get_json(silent=True) or {}
    new_status = body.get("status")
    if new_status not in {"blocked", "allowlisted", "resolved"}:
        return jsonify({"error": "'status' must be one of blocked/allowlisted/resolved"}), 400

    try:
        result = database.detections.update_one(
            {"detectionId": detection_id}, {"$set": {"status": new_status}}
        )
    except PyMongoError as exc:
        return jsonify({"error": f"database unavailable: {exc}"}), 503

    if result.matched_count == 0:
        return jsonify({"error": "detection not found"}), 404

    doc = database.detections.find_one({"detectionId": detection_id}, {"_id": 0})
    return jsonify(doc), 200
