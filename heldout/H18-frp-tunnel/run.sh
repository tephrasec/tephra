#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Lab use only. Atomic Red Team T1572 test 8, in the victim pod.
# Exit 99: the technique did not take effect.
sed -i "s/^serverAddr = .*/serverAddr = \"127.0.0.1\"/" /opt/ExternalPayloads/frp/frpc.toml
sed -i "s/^serverPort = .*/serverPort = 7000/" /opt/ExternalPayloads/frp/frpc.toml
nohup /opt/ExternalPayloads/frp/frpc -c /opt/ExternalPayloads/frp/frpc.toml >/dev/null 2>&1 &
sleep 2
pgrep -x frpc >/dev/null || exit 99
