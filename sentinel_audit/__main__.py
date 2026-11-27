"""Package entrypoint allowing `python3 -m sentinel_audit`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
