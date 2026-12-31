#!/bin/sh
# What test-probes.sh and test-checks.sh share, to be sourced, not run: the
# answers of contained_refusal, the guard that stops a check or a probe on a
# machine that is not a virtual machine started contained, over stand-ins for
# every command it asks and a marker file of the test's own. The caller has
# sourced scripts/vm/test-lib.sh, so `$T`, `pass` and `fail` are there.
#
# guardbad FILE: how many of its thirteen machines FILE's contained_refusal
# answers wrongly (99 where the function is not in FILE). The function is cut
# out of FILE by its first line and run under sh, with only a folder of
# stand-ins and grep and awk on its PATH, so that a command that is "not
# installed" is one the stand-ins leave out, whatever the host has.

gb_grep=$(command -v grep)
gb_awk=$(command -v awk)

# gb_machine MARKER VM CONTAINER IP PING: the folder of stand-ins for one
# machine. MARKER is yes, no or bare (a file without the marker's word); VM,
# CONTAINER and PING are "RC [OUT]", or "missing" for a command that is not
# there; IP is its output, "missing" or "none" for no route.
gb_machine() {
	rm -r -f -- "${T:?}/gbin"
	mkdir -p "$T/gbin"
	ln -s "$gb_grep" "$T/gbin/grep"
	ln -s "$gb_awk" "$T/gbin/awk"
	case $1 in
	yes) printf 'contained vm=test at=1\n' > "$T/gmarker" ;;
	bare) printf 'started\n' > "$T/gmarker" ;;
	*) rm -f "$T/gmarker" ;;
	esac
	if [ "$2" != missing ]; then
		printf '#!/bin/sh\ncase $1 in\n--vm) echo %s; exit %s ;;\n--container) echo none; exit %s ;;\nesac\nexit 2\n' "${2#* }" "${2%% *}" "$3" > "$T/gbin/systemd-detect-virt"
		chmod 755 "$T/gbin/systemd-detect-virt"
	fi
	if [ "$4" != missing ]; then
		out=$4
		[ "$out" != none ] || out=""
		printf '#!/bin/sh\necho "%s"\nexit 0\n' "$out" > "$T/gbin/ip"
		chmod 755 "$T/gbin/ip"
	fi
	if [ "$5" != missing ]; then
		# Answers by what it is asked: the gateway the stand-in ip names gets
		# the machine's answer, and any other address answers, so that a guard
		# that pings another address sees a host that is reached.
		printf '#!/bin/sh\nfor a in "$@"; do last=$a; done\n[ "$last" = 192.168.64.1 ] || exit 0\nexit %s\n' "$5" > "$T/gbin/ping"
		chmod 755 "$T/gbin/ping"
	fi
}

# gb_expect WANT TEXT: that the last answer ended with rc=WANT and, where TEXT
# is not empty, said it.
gb_answer=
gb_expect() {
	case $gb_answer in *"rc=$1") ;; *) return 1 ;; esac
	[ -z "$2" ] || case $gb_answer in *"$2"*) ;; *) return 1 ;; esac
	[ "$1" = 1 ] || [ "$gb_answer" = "rc=0" ]
}

guardbad() {
	awk '/^contained_refusal\(\) \{/ {f = 1} f {print} f && /^}/ {f = 0}' "$1" > "$T/guard-fn-real.sh"
	[ -s "$T/guard-fn-real.sh" ] || {
		echo 99
		return
	}
	# The function reads a fixed marker; this runs it over a copy that reads the test's own.
	sed "s#/run/guard-contained#$T/gmarker#g" "$T/guard-fn-real.sh" > "$T/guard-fn.sh"
	cmp -s "$T/guard-fn-real.sh" "$T/guard-fn.sh" && {
		echo 98
		return
	}
	gb_bad=0
	vm_ok="0 kvm"
	route="default via 192.168.64.1 dev enp0s1 proto dhcp"
	gb_try() {
		gb_answer=$(PATH="$T/gbin" /bin/sh -c '. "$1"; contained_refusal; echo "rc=$?"' sh "$T/guard-fn.sh" 2>&1)
	}
	# A virtual machine started contained: all four hold.
	gb_machine yes "$vm_ok" 1 "$route" 1
	gb_try
	gb_expect 0 "" || gb_bad=$((gb_bad + 1))
	# No marker; a file that is not the marker; and a machine whose ICMP is
	# filtered, so that its gateway does not answer, but that was not started
	# contained: the marker is what refuses it.
	gb_machine no "$vm_ok" 1 "$route" 1
	gb_try
	gb_expect 1 "does not hold the marker" || gb_bad=$((gb_bad + 1))
	# What the reader is told to do: put the marker back from the host, after
	# confirming the VM is contained, and it is the reader's judgement.
	case $gb_answer in *"sh scripts/vm/mark-contained.sh VM"*"no sudo on the host"*"is your judgement"*) ;; *) gb_bad=$((gb_bad + 1)) ;; esac
	gb_machine bare "$vm_ok" 1 "$route" 1
	gb_try
	gb_expect 1 "does not hold the marker" || gb_bad=$((gb_bad + 1))
	# Not a virtual machine: none, and a bare machine that says none and
	# succeeds.
	gb_machine yes "1 none" 1 "$route" 1
	gb_try
	gb_expect 1 "this is not a virtual machine" || gb_bad=$((gb_bad + 1))
	gb_machine yes "0 none" 1 "$route" 1
	gb_try
	gb_expect 1 "this is not a virtual machine" || gb_bad=$((gb_bad + 1))
	# A container, in a machine that says it is virtual.
	gb_machine yes "$vm_ok" 0 "$route" 1
	gb_try
	gb_expect 1 "runs in a container" || gb_bad=$((gb_bad + 1))
	# A command that is not there is a refusal that says so, never a pass.
	gb_machine yes missing 1 "$route" 1
	gb_try
	gb_expect 1 "systemd-detect-virt is not installed" || gb_bad=$((gb_bad + 1))
	gb_machine yes "$vm_ok" 1 missing 1
	gb_try
	gb_expect 1 "ip or ping is not installed" || gb_bad=$((gb_bad + 1))
	gb_machine yes "$vm_ok" 1 "$route" missing
	gb_try
	gb_expect 1 "ip or ping is not installed" || gb_bad=$((gb_bad + 1))
	# No default route is a refusal, not a gateway to show out of reach.
	gb_machine yes "$vm_ok" 1 none 1
	gb_try
	gb_expect 1 "no default route" || gb_bad=$((gb_bad + 1))
	# The host reached.
	gb_machine yes "$vm_ok" 1 "$route" 0
	gb_try
	gb_expect 1 "the VM reaches its gateway, 192.168.64.1, which is its host" || gb_bad=$((gb_bad + 1))
	# A ping that could not run, by its exit status, is not a gateway that is out of reach.
	gb_machine yes "$vm_ok" 1 "$route" 2
	gb_try
	gb_expect 1 "ping could not run (exit 2)" || gb_bad=$((gb_bad + 1))
	gb_machine yes "$vm_ok" 1 "$route" 127
	gb_try
	gb_expect 1 "ping could not run (exit 127)" || gb_bad=$((gb_bad + 1))
	echo "$gb_bad"
}
