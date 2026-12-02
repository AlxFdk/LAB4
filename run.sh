#!/usr/bin/env sh
set -eu

if command -v python3 >/dev/null 2>&1; then
    python3 code_n4_Федюк_Олександр_Дмитрович.py "$@"
else
    python code_n4_Федюк_Олександр_Дмитрович.py "$@"
fi