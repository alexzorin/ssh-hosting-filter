#!/bin/sh
set -eu
if [ "$(id -u)" -ne 0 ]; then
    echo 'Run the installer as root.' >&2
    exit 1
fi
if [ ! -x /usr/bin/python3 ]; then
    echo 'Install the python3 package first.' >&2
    exit 1
fi
umask 077
bundle=$(mktemp -d)
trap 'rm -rf -- "$bundle"' EXIT
trap 'exit 1' HUP INT TERM
# The release builder inserts the tagged payload here.
@PAYLOAD@
/usr/bin/python3 "$bundle/apply.py" install "$@"
