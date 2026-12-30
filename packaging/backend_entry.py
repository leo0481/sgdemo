"""Console entry point for the frozen desktop backend and hook bridge."""

import sys

from sgdemo.cli import main

if __name__ == "__main__":
    # Hook runners exchange UTF-8 JSON through pipes, including on Windows.
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if stream is not None:
            stream.reconfigure(encoding="utf-8")
    sys.exit(main())
