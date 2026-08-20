#!/bin/sh
set -eu

exec socat STDIO UNIX-CONNECT:/run/gvmd/gvmd.sock

