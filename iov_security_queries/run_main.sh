#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
command -v proverif >/dev/null
command -v tamarin-prover >/dev/null
command -v maude >/dev/null
mkdir -p rerun
proverif handshake_security_only.pv 2>&1 | tee rerun/proverif-security-output.txt
tamarin-prover handshake.spthy --prove +RTS -N2 -RTS 2>&1 | tee rerun/tamarin-output.txt
