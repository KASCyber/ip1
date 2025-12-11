from app import create_app, db
from app.models import DomainScan
from flask_migrate import Migrate

app = create_app()
migrate = Migrate(app, db)

if __name__ == "__main__":
    with app.app_context():
        db.create_all()  # Create database tables if they don't exist
    try:
        app.run(debug=False, host="0.0.0.0", port=8000)
    except Exception as e:
        print(f"Error starting the server: {e}")
