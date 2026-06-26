# PyMongo connection + query helpers: insert_detection, list_detections, stats_summary, stats_trends.
import os

from dotenv import load_dotenv
from pymongo import DESCENDING, MongoClient

load_dotenv()

MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
DB_NAME = os.getenv("MONGO_DB_NAME", "secretguard")

_client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
_db = _client[DB_NAME]
detections = _db["detections"]


def insert_detection(doc):
    """Insert a detection document; returns its detectionId."""
    detections.insert_one(doc)
    return doc["detectionId"]


def list_detections(filters=None, page=1, limit=20):
    """Return a paginated, newest-first list of detections matching filters."""
    query = filters or {}
    skip = max(page - 1, 0) * limit
    cursor = (
        detections.find(query, {"_id": 0})
        .sort("timestamp", DESCENDING)
        .skip(skip)
        .limit(limit)
    )
    return list(cursor)


def stats_summary():
    """Return total count plus breakdowns by severity and by secret type."""
    by_severity = {
        doc["_id"]: doc["count"]
        for doc in detections.aggregate([{"$group": {"_id": "$severity", "count": {"$sum": 1}}}])
    }
    by_type = {
        doc["_id"]: doc["count"]
        for doc in detections.aggregate([{"$group": {"_id": "$secretType", "count": {"$sum": 1}}}])
    }
    return {
        "total": detections.count_documents({}),
        "bySeverity": by_severity,
        "byType": by_type,
    }


def stats_trends(date_from=None, date_to=None):
    """Return detection counts grouped by day, optionally bounded by [date_from, date_to]."""
    match = {}
    if date_from or date_to:
        match["timestamp"] = {}
        if date_from:
            match["timestamp"]["$gte"] = date_from
        if date_to:
            match["timestamp"]["$lte"] = date_to

    pipeline = []
    if match:
        pipeline.append({"$match": match})
    pipeline += [
        {
            "$group": {
                "_id": {"$dateToString": {"format": "%Y-%m-%d", "date": "$timestamp"}},
                "count": {"$sum": 1},
            }
        },
        {"$sort": {"_id": 1}},
    ]
    return [{"date": doc["_id"], "count": doc["count"]} for doc in detections.aggregate(pipeline)]


if __name__ == "__main__":
    try:
        from app.models import build_detection
    except ImportError:  # allows `python app/database.py` direct execution
        import sys
        from pathlib import Path

        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
        from app.models import build_detection

    print(f"Connecting to {MONGO_URI} (db = {DB_NAME})...")
    try:
        _client.admin.command("ping")
        print("Connected.")

        fake_doc = build_detection(
            file_name="config.py",
            secret_type="AWS Access Key",
            detection_method="regex",
            masked_sample="AK****************LE",
            line_number=42,
            developer_name="alice",
            repository_name="payments-api",
        )
        inserted_id = insert_detection(fake_doc)
        print("Inserted detection:", inserted_id)

        readback = list_detections(filters={"detectionId": inserted_id})
        print("Read back:", readback)

        print("Stats summary:", stats_summary())
    except Exception as exc:
        print(f"Could not reach MongoDB at {MONGO_URI}: {exc}")
        print("Set MONGO_URI in a .env file (local MongoDB or an Atlas free cluster) and try again.")
