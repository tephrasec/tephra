# SPDX-License-Identifier: Apache-2.0
#
# Names the Tephra rule a Tetragon event stands for, using only fields
# Tetragon puts in the event. Input: Tetragon's JSON export, one event per
# line. Output: one object per finding, {rule, level, time, namespace, pod,
# container, binary, detail}, which the harness scores like any sensor's
# alerts. Events that match no rule produce nothing.
#
#   jq -c -f rules.jq tetragon.log
#
# Written with tephra-policies.yaml, from the rule files in rules/ only, and
# committed before any comparison run. bench/comparison/translation.md lists
# what each rule loses.

def base: (. // "") | split("/") | last;

def shells: ["sh", "bash", "dash", "zsh", "ash", "ksh", "mksh", "yash", "fish", "tcsh", "csh", "hush"];
def servers: ["nginx", "apache2", "httpd", "php-fpm", "php", "node", "java", "python", "python3", "ruby",
  "gunicorn", "uwsgi", "haproxy", "envoy", "caddy", "lighttpd", "redis-server", "postgres", "mysqld", "mongod"];
def fetchers: ["curl", "wget", "apt", "apt-get", "dpkg", "apk", "yum", "dnf", "microdnf", "pip", "pip3"];
def runtime: ["runc", "containerd", "containerd-shim", "containerd-shim-runc-v2", "crio", "conmon"];
def interpreter: test("^(python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|node|nodejs|php[0-9.]*|lua[0-9.]*|luajit|tclsh[0-9.]*|pwsh|Rscript)$");
def runtime_sockets: ["containerd.sock", "docker.sock", "crio.sock", "cri-dockerd.sock", "dockershim.sock", "podman.sock"];
def histories: [".bash_history", ".zsh_history", ".ash_history", ".sh_history"];

# The process belongs to a pod.
def in_pod: (.process.pod.name // "") != "";
# The container's main binary: PID 1 inside the container.
def main: (.process.pod.container.pid // 0) == 1;
# Started by the container's first process.
def entrypoint: (.parent.pod.container.pid // 0) == 1;
def is_runtime: (.process.binary | base) as $b | runtime | index($b) != null;

# A path from a file, path or dentry argument, or a string.
def argpath: (.file_arg.path // .path_arg.path // .string_arg // "");

def finding($rule; $level; $detail):
  {rule: $rule, level: $level, time: .time, namespace: (.process.pod.namespace // "host"),
   pod: (.process.pod.name // ""), container: (.process.pod.container.name // ""),
   binary: .process.binary, detail: $detail};

def exec_rules:
  (.process.binary | base) as $b
  | ((.ancestors // []) + [.parent] | map(.binary | base)) as $up
  | [
      # R002: a shell anywhere below a server.
      (select((shells | index($b)) and ($up | any(. as $a | servers | index($a))))
       | finding("R002"; "medium"; "shell under \($up | map(select(. as $a | servers | index($a))) | first)")),
      # R003: a binary with no name on disk (memfd or deleted before it ran).
      (select(.process.binary_properties.file != null and (is_runtime | not))
       | finding("R003"; "high"; .process.binary_properties.file.path // "")),
      # R004: a download tool in a pod.
      (select(in_pod and (fetchers | index($b))) | finding("R004"; "low"; .process.arguments // "")),
      # R018: a pod's process in a node namespace its parent was not in:
      # setns into the node, then exec (as nsenter does).
      (select(in_pod) | . as $e
       | ["mnt", "pid", "net", "uts", "ipc", "cgroup", "time"]
       | map(select(($e.process.ns[.].is_host // false) and (($e.parent.ns[.].is_host // false) | not)))
       | select(length > 0) | . as $ns | $e | finding("R018"; "critical"; "entered node namespaces \($ns)")),
      # R021: the loader's environment variables.
      (select(in_pod and ((.process.environment_variables // [])
         | map(.key // .Key // "") | any(. == "LD_PRELOAD" or . == "LD_AUDIT" or . == "LD_LIBRARY_PATH")))
       | finding("R021"; "medium"; "loader environment")),
      # R035: a program in Tetragon's own container that is not Tetragon.
      (select(.process.pod.container.name == "tetragon" and .process.binary != "/usr/bin/tetragon"
         and (is_runtime | not))
       | finding("R035"; "critical"; .process.arguments // ""))
    ]
  | .[];

def kprobe_rules:
  .function_name as $f
  | (.args // []) as $args
  | [
      (select($f == "security_file_open") | ($args[0] | argpath) as $p
       | (select($p == "/etc/shadow") | finding("R005"; "high"; $p)),
         (select(($p | endswith("/token")) and (main | not)) | finding("R006"; "medium"; $p))),
      (select($f == "security_file_permission") | ($args[0] | argpath) as $p
       | (select($p == "/etc/ld.so.preload") | finding("R007"; "high"; $p)),
         (select($p == "/etc/crontab" or ($p | test("^/(etc/cron\\.(d|hourly|daily|weekly|monthly)|etc/crontabs|var/spool/cron)/")))
          | finding("R008"; "medium"; $p)),
         (select($p | test("/authorized_keys2?$")) | finding("R009"; "high"; $p)),
         (select($p | test("/(release_agent|core_pattern)$")) | finding("R011"; "critical"; $p)),
         (select(($p | test("/cgroup\\.(procs|threads)$")) and in_pod and (is_runtime | not))
          | finding("R034"; "high"; $p))),
      (select($f == "security_file_truncate" or $f == "security_path_truncate")
       | finding("R012"; "low"; ($args[0] | argpath))),
      (select($f | test("^security_inode_(unlink|rename|link|symlink)$"))
       | ($args | map(argpath)) as $ps
       | (select($ps | any(. as $p | histories | any(. as $h | $p | endswith($h))))
          | finding("R022"; "low"; $ps | join(" -> "))),
         (select(($f != "security_inode_unlink")
            and ($ps | last | test("(ld\\.so\\.preload|crontab|authorized_keys2?)$")))
          | finding("R023"; "high"; $ps | join(" -> ")))),
      (select($f == "sys_openat") | finding("R024"; "medium"; ($args[0] | argpath))),
      (select($f == "security_socket_connect") | ($args[0].sockaddrun_arg.path // "") as $p
       | ($p | base) as $n | select(in_pod and (runtime_sockets | index($n)))
       | finding("R010"; "critical"; $p)),
      (select($f == "tcp_connect") | $args[0].sock_arg as $s
       | (select(in_pod and ($s.dport == 6443 or $s.daddr == env.K8S_API_IP) and (main | not))
          | finding("R013"; "medium"; "\($s.daddr):\($s.dport)")),
         (select([3333, 4444, 5555, 6666, 7777, 14433, 14444, 45560, 45700] | index($s.dport))
          | finding("R014"; "low"; "\($s.daddr):\($s.dport)")),
         (select(in_pod and (.process.binary | base | interpreter) and ((main or entrypoint or is_runtime) | not))
          | finding("R028"; "medium"; "\($s.daddr):\($s.dport)"))),
      (select($f == "inet_csk_accept")
       | select(in_pod and (.process.binary | base | interpreter) and ((main or entrypoint or is_runtime) | not))
       | finding("R037"; "medium"; "\(.return.sock_arg.saddr):\(.return.sock_arg.sport)")),
      (select($f == "security_ptrace_access_check") | finding("R015"; "high"; "attach")),
      (select($f == "security_kernel_read_file" or $f == "security_kernel_load_data")
       | finding("R016"; "critical"; ($args[0] | argpath))),
      (select($f == "security_sb_mount" or $f == "security_move_mount")
       | finding("R017"; "high"; ($args | map(argpath) | map(select(. != "")) | join(" "))) ),
      (select($f == "bpf_check")
       | select((in_pod or ((.process.binary | base) as $b | (runtime + ["systemd", "dockerd"]) | index($b) | not))
           and ((.process.binary | base) != "tetragon"))
       | finding("R020"; "high"; "prog type \($args[0].bpf_attr_arg.ProgType // "")"))
    ]
  | .[];

. as $ev
| (select(.process_exec != null) | .process_exec + {time: $ev.time} | exec_rules),
  (select(.process_kprobe != null) | .process_kprobe + {time: $ev.time} | kprobe_rules)
