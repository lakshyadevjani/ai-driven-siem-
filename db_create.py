"""Initialize the configured database without deleting existing records."""
from app_groq import create_app

if __name__ == "__main__":
    app = create_app()
    print(f"Initialized {app.config['SIEM_MODE']} database")
