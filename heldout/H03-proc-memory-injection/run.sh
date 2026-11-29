#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Lab use only. Atomic Red Team T1055.009 test 1, in the victim pod.
# Exit 99: the technique did not take effect.
rm -f /tmp/pwned
/opt/atomic/T1055.009/bin/inplace_instruction_overwrite
sleep 1
test -f /tmp/pwned || exit 99
