#!/bin/sh
# What this Linux kernel offers Guard, read only: its version, the active
# Linux security modules, the configuration options the spike asks about,
# BTF, and whether root is at hand. Changes nothing.
# Usage: sh scripts/linux/kernel-facts.sh
set -u
echo "== system"
uname -srm
[ -r /etc/os-release ] && sed -n 's/^PRETTY_NAME=//p' /etc/os-release
echo "== active security modules"
if [ ! -r /sys/kernel/security/lsm ]; then
	sudo -n mount -t securityfs none /sys/kernel/security 2> /dev/null
fi
cat /sys/kernel/security/lsm 2> /dev/null || sudo -n cat /sys/kernel/security/lsm 2> /dev/null || echo "(not readable)"
echo
echo "== configuration"
options='CONFIG_LSM|CONFIG_BPF_LSM|CONFIG_BPF_SYSCALL|CONFIG_BPF_JIT|CONFIG_DEBUG_INFO_BTF|CONFIG_BPF_KPROBE_OVERRIDE|CONFIG_FANOTIFY|CONFIG_FANOTIFY_ACCESS_PERMISSIONS|CONFIG_SECURITY_LANDLOCK|CONFIG_PROC_EVENTS|CONFIG_CONNECTOR'
config="/boot/config-$(uname -r)"
if [ -r "$config" ]; then
	echo "(from $config)"
	grep -E "^($options)=|^# ($options) is not set" "$config"
elif [ -r /proc/config.gz ]; then
	echo "(from /proc/config.gz)"
	zcat /proc/config.gz | grep -E "^($options)=|^# ($options) is not set"
else
	echo "(no configuration file found)"
fi
echo "== BTF"
if [ -r /sys/kernel/btf/vmlinux ]; then echo "/sys/kernel/btf/vmlinux present"; else echo "no /sys/kernel/btf/vmlinux"; fi
echo "== boot line"
cat /proc/cmdline
echo "== root"
if sudo -n true 2> /dev/null; then echo "passwordless sudo: yes"; else echo "passwordless sudo: no"; fi
id
