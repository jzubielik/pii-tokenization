# Copied to main.py at the root of the Runtime package (make package); the Runtime
# starts it as `opentelemetry-instrument main.py`.
from agent.app import create_app
from agent.logs import configure_stdout

if __name__ == "__main__":
    configure_stdout()
    create_app().run()
