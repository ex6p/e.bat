#!/bin/sh
set -e
cd "$(dirname "$0")"
make
install -Dm755 e.cat /usr/local/bin/e.cat
echo "installed: /usr/local/bin/e.cat"
e.cat --version