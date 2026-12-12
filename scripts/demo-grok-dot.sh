#!/bin/sh
# Real local endpoints and relay. The two agent runtimes are simulated.
exec python3 -u "$(dirname "$0")/demo.py" exchange "$@"
