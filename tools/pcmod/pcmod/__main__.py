"""Allow ``python3 -m pcmod`` to run the rs-pcmod command line interface."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
