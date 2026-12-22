"""Start the Python test server on the port given as the first argument.

aws-crypto-tools-commons' orchestrator starts the server with
``python -m s3ec_test_server <port>`` from this server's directory.
Without an argument, the server uses port 8081, like ``src/main.py``.
"""

import sys

import uvicorn

from src.main import app

DEFAULT_PORT = 8081


def main(argv):
    """Run the server until it is stopped."""
    port = int(argv[1]) if len(argv) > 1 else DEFAULT_PORT
    uvicorn.run(app, host="localhost", port=port)


if __name__ == "__main__":
    main(sys.argv)
