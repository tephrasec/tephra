#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Lab use only. Atomic Red Team T1571 test 2, in the victim pod.
# Exit 99: the technique did not take effect.
out=$(echo quit | timeout 10 telnet c2 8081 2>&1)
echo "$out"
echo "$out" | grep -q Connected || exit 99
