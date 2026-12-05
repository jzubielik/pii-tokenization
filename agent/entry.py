# Copied to main.py at the root of the Runtime package (make agent-package); the Runtime
# starts it as `opentelemetry-instrument main.py`.
from agent.app import create_app

if __name__ == "__main__":
    create_app().run()
