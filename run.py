import os

from app import create_app

if __name__ == "__main__":
    # Local use binds to loopback only. Hosting platforms use gunicorn (see Procfile) instead.
    create_app().run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 5000)), debug=False)
