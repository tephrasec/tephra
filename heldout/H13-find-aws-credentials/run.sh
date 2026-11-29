#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Lab use only. Atomic Red Team T1552.001 test 1, in the victim pod.
# Exit 99: the technique did not take effect.
out=$(find / -path '*/.aws/credentials' -type f 2>/dev/null)
echo "$out"
[ -n "$out" ] || exit 99
