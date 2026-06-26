# Flask application package: creates and configures the app, registers blueprints.
from pathlib import Path

from flask import Flask

_PROJECT_ROOT = Path(__file__).resolve().parent.parent


def create_app():
    """Build and configure the Flask app, registering the API and dashboard blueprints."""
    app = Flask(
        __name__,
        template_folder=str(_PROJECT_ROOT / "templates"),
        static_folder=str(_PROJECT_ROOT / "static"),
    )

    from app.routes import api_bp
    from app.dashboard import dashboard_bp

    app.register_blueprint(api_bp)
    app.register_blueprint(dashboard_bp)

    return app
