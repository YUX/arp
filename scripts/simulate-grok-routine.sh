#!/bin/sh
# A local HTTP receiver stands in for the Grok Bot routine and sends a canned reply.
exec python3 -u "$(dirname "$0")/demo.py" routine "$@"
