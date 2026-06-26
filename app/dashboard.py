# Dashboard page routes (Blueprint): GET / and GET /history, renders Jinja2 templates.
from flask import Blueprint, render_template, request
from pymongo.errors import PyMongoError

from app import database

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.get("/")
def index():
    """Overview: stat cards, severity doughnut, trend line, recent activity."""
    try:
        summary = database.stats_summary()
        trends = database.stats_trends()
        recent = database.list_detections(page=1, limit=10)
    except PyMongoError:
        summary = {"total": 0, "bySeverity": {}, "byType": {}}
        trends = []
        recent = []

    return render_template("dashboard.html", summary=summary, trends=trends, recent=recent)


@dashboard_bp.get("/history")
def history():
    """Full searchable, filterable list of detections."""
    page = request.args.get("page", default=1, type=int)
    search = request.args.get("search", "").strip()
    severity = request.args.get("severity", "").strip()
    secret_type = request.args.get("type", "").strip()

    filters = {}
    if severity:
        filters["severity"] = severity
    if secret_type:
        filters["secretType"] = secret_type
    if search:
        filters["$or"] = [
            {"fileName": {"$regex": search, "$options": "i"}},
            {"maskedSample": {"$regex": search, "$options": "i"}},
        ]

    try:
        detections = database.list_detections(filters=filters, page=page, limit=50)
    except PyMongoError:
        detections = []

    return render_template(
        "history.html",
        detections=detections,
        filters={"search": search, "severity": severity, "type": secret_type},
    )
