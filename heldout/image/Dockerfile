# SPDX-License-Identifier: Apache-2.0
#
# The target image of the held-out scenarios (heldout/README.md): Ubuntu with
# every tool the selected Atomic Red Team tests need already installed, so
# that no scenario installs a package (which would be an alert of its own),
# and the test sources they run, from Atomic Red Team at commit
# a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6 (MIT, atomic/LICENSE.txt).
# Built in the lab: make heldout-image. Lab use only.
FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      sudo gcc make libc6-dev python3 python3-venv tcpdump telnet curl openssl vim \
      iputils-ping procps ca-certificates login passwd \
 && rm -rf /var/lib/apt/lists/*

# Test sources. T1055.009's injector is compiled here, as its prerequisite does.
COPY atomic/ /opt/atomic/
RUN mkdir -p /opt/atomic/T1055.009/bin \
 && make -C /opt/atomic/T1055.009/src ../bin/inplace_instruction_overwrite \
 && chmod +x /opt/atomic/T1546.005/src/echo-art-fish.sh

# frp 0.71.0, the version T1572's test names, checked against its release.
ADD --checksum=sha256:84f27e39f11169f7adcef8e8b70c9329de17747b1f14dad9fb95eef5682ea716 \
    https://github.com/fatedier/frp/releases/download/v0.71.0/frp_0.71.0_linux_amd64.tar.gz /tmp/frp.tgz
RUN mkdir -p /opt/ExternalPayloads/frp \
 && tar -xzf /tmp/frp.tgz -C /opt/ExternalPayloads/frp --strip-components=1 frp_0.71.0_linux_amd64/frpc frp_0.71.0_linux_amd64/frpc.toml \
 && rm /tmp/frp.tgz

# What the credential searches look for, so that each technique has
# something to find. None of it is a real secret.
RUN mkdir -p /root/.aws /root/.ssh \
 && printf '[default]\naws_access_key_id = AKIALABEXAMPLE0000000\naws_secret_access_key = lab-example-not-a-secret\n' > /root/.aws/credentials \
 && printf 'ls\nmysql -u app -p lab-example-password\nssh admin@db\n' > /root/.bash_history \
 && printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nlab example, not a key\n-----END OPENSSH PRIVATE KEY-----\n' > /root/.ssh/id_rsa \
 && chmod 600 /root/.ssh/id_rsa

CMD ["sleep", "infinity"]
