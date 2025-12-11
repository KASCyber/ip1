from flask import Flask
from flask_cors import CORS
from app.config.settings import Config
from flask_sqlalchemy import SQLAlchemy
# from .models import DomainScan

db = SQLAlchemy()


def create_app(config_class=Config):
    app = Flask(__name__)
    CORS(app, resources={r"/*": {"origins": "*"}})  # Allows all origins
    # Configure the database

    app.config.from_object(config_class)  # Adjust as needed

    from app.routes import domain_blueprint
    from app.wordpress.routes import wp_blueprint
    from app.HistoricalData.routes import hp_blueprint
    from app.VulnScanner.routes import vuln_scanner_blueprint

    app.register_blueprint(domain_blueprint)
    app.register_blueprint(wp_blueprint)
    app.register_blueprint(hp_blueprint)
    app.register_blueprint(vuln_scanner_blueprint)
    db.init_app(app)
    return app
