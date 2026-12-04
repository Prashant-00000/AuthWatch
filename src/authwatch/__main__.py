"""Entry point for running ``python -m authwatch``."""

import sys

from authwatch.cli import main

if __name__ == "__main__":
    sys.exit(main())
