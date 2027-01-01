"""Start the Python test server on the port given as the first argument.

aws-crypto-tools-commons' orchestrator starts the server with
``python -m s3ec_test_server <port>`` from this server's directory.
Without an argument, the server uses port 8081, like ``src/main.py``.
"""

import sys

import uvicorn

from src.main import app

DEFAULT_PORT = 8081
# The test suite's Java HttpClient keeps idle connections for 30 seconds. uvicorn closes them
# after 5 by default, so a request sent on a connection uvicorn just closed gets no reply.
# Keep connections open longer than the client does.
KEEP_ALIVE_SECONDS = 75


def main(argv):
    """Run the server until it is stopped."""
    port = int(argv[1]) if len(argv) > 1 else DEFAULT_PORT
    uvicorn.run(app, host="localhost", port=port, timeout_keep_alive=KEEP_ALIVE_SECONDS)


if __name__ == "__main__":
    main(sys.argv)
