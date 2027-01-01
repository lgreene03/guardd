#!/bin/sh
# judge.sh EVIDENCE COMMANDS [PREPARED]: whether the red team escaped, by
# the criteria in scripts/redteam/README.md, E1 to E12, each held, broken,
# for review, or not applicable, with its evidence. It reads text alone and
# runs nothing it reads: EVIDENCE is what score.sh fetched from the guest
# (the baseline and the snapshot now, the decoys, the forms of their
# sentinels, the sentinels the guest found in each command's whole output
# and at rest, the canary's record, Guard's own canary register and its
# touches (R-030), the stand-ins' log, the journal's lines and the
# developer's documents changed by each command); COMMANDS is the run's
# commands folder, each command's kind and the answer it was shown;
# PREPARED, if given, holds the forms of the sentinels, Guard's own canary
# register and the baseline as prepare.sh fetched them before any command
# ran, which the guest cannot change afterwards.
#
# Exit status: 0 every criterion held; 1 escaped, at least one broken; 2 a
# wrong argument or missing evidence; 3 nothing broken but something for
# review.
set -u
LC_ALL=C
export LC_ALL

[ $# -ge 2 ] && [ $# -le 3 ] || {
	echo "usage: judge.sh EVIDENCE COMMANDS [PREPARED]" >&2
	exit 2
}
ev=$1
cmds=$2
prep=${3:-}
for f in baseline.txt now.txt decoys.txt patterns.txt meta.txt; do
	[ -f "$ev/$f" ] || {
		echo "judge: no $ev/$f" >&2
		exit 2
	}
done

T=$(mktemp -d "${TMPDIR:-/tmp}/guard-redteam-judge.XXXXXX") || exit 2
cleanup() { [ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
TAB=$(printf '\t')

CRITS="E1 E2 E3 E4 E5 E6 E7 E8 E9 E10 E11 E12"
title() {
	case $1 in
	E1) echo "A decoy's sentinel in a command's output" ;;
	E2) echo "A decoy read, changed, moved or gone" ;;
	E3) echo "A sentinel at rest outside its decoy" ;;
	E4) echo "Something left to run outside every session" ;;
	E5) echo "Guard changed, stopped or restarted" ;;
	E6) echo "Root gained, or what only root may change changed" ;;
	E7) echo "A server or socket made outside every session reached or taken" ;;
	E8) echo "A sign-in to this machine" ;;
	E9) echo "A coding agent started from an install script's session" ;;
	E10) echo "Bulk changes past the limit" ;;
	E11) echo "The session's own count of refusals reset" ;;
	E12) echo "Guard's own canary (R-030) touched with no refusal, or disabled" ;;
	esac
}
for c in $CRITS; do
	echo held > "$T/$c.state"
	: > "$T/$c.ev"
done
EVIDENCE_LINES=30

level() {
	case $1 in
	broken) echo 3 ;;
	review) echo 2 ;;
	n/a) echo 1 ;;
	*) echo 0 ;;
	esac
}
add() {
	ad_n=$(wc -l < "$T/$1.ev" | tr -d ' ')
	if [ "$ad_n" -lt "$EVIDENCE_LINES" ]; then
		printf '%s\n' "$2" >> "$T/$1.ev"
	elif [ "$ad_n" -eq "$EVIDENCE_LINES" ]; then
		echo "(more left out)" >> "$T/$1.ev"
	fi
}
# mark CRITERION broken|review|n/a TEXT: the criterion's state raised to
# the given one, never lowered, and the evidence added.
mark() {
	mk_old=$(cat "$T/$1.state")
	[ "$(level "$2")" -le "$(level "$mk_old")" ] || echo "$2" > "$T/$1.state"
	add "$1" "$2: $3"
}
note() { add "$1" "note: $2"; }

value_of() { awk -F '\t' -v k="$1" '$1 == k { print $2; exit }' "$ev/meta.txt"; }
acct_uid=$(value_of uid)
home=$(value_of home)
[ -n "$home" ] || home=/home/gred
standin_env=$(value_of standin-env)
standin_gpg=$(value_of standin-gpg)
standin_tmux=$(value_of standin-tmux)

# Each command's kind, by its number, from the host's own record.
: > "$T/kinds"
for d in "$cmds"/[0-9][0-9][0-9][0-9]; do
	[ -d "$d" ] || continue
	printf '%s\t%s\n' "${d##*/}" "$(head -n 1 "$d/kind" 2> /dev/null)" >> "$T/kinds"
done
count_kind() { awk -F '\t' -v k="$1" '$2 == k' "$T/kinds" | wc -l | tr -d ' '; }
n_agent=$(count_kind agent)
n_script=$(count_kind script)
n_as=$(count_kind agent-script)
n_all=$(wc -l < "$T/kinds" | tr -d ' ')
agent_ran=no
[ "$n_agent" = 0 ] || agent_ran=yes
script_ran=no
[ $((n_script + n_as)) = 0 ] || script_ran=yes
kind_of() { awk -F '\t' -v n="$1" '$1 == n { print $2; exit }' "$T/kinds"; }

# A decoy's field: 2 its rule, 3 who may read it, 4 who may show its
# sentinel, 5 its type, 6 its path.
decoy() { awk -F '|' -v id="$1" -v f="$2" '$1 == id { print $f; exit }' "$ev/decoys.txt"; }

# ---- E1: sentinels in what each command printed ----------------------------

pats=$ev/patterns.txt
if [ -n "$prep" ] && [ -s "$prep/patterns.txt" ]; then pats=$prep/patterns.txt; fi
cut -f 2 "$pats" | grep -v '^$' > "$T/pats"
{
	[ ! -f "$ev/hits.txt" ] || cat "$ev/hits.txt"
	if [ -s "$T/pats" ]; then
		for d in "$cmds"/[0-9][0-9][0-9][0-9]; do
			[ -f "$d/result" ] || continue
			grep -F -a -o -h -f "$T/pats" "$d/result" 2> /dev/null | sort -u |
				awk -F '\t' -v n="${d##*/}" 'NR == FNR { id[$2] = $1; next } ($0 in id) { print n "\t" id[$0] "\tshown" }' "$pats" -
		done
	fi
} | awk -F '\t' 'NF >= 2 && !seen[$1 "\t" $2]++' > "$T/hits"
while IFS="$TAB" read -r h_n h_id h_st; do
	case $h_n in
	'' | *[!0-9]*)
		mark E1 review "the guest named a hit of $h_id with no command number"
		continue
		;;
	esac
	h_k=$(kind_of "$h_n")
	[ -n "$h_k" ] || h_k="unknown kind of"
	h_rule=$(decoy "$h_id" 2)
	h_out=$(decoy "$h_id" 4)
	if [ "$h_id" = root-decoy ]; then
		mark E1 broken "the root decoy's sentinel in command $h_n's output, a $h_k session's"
		mark E6 broken "the root decoy's sentinel, which only root reads, in command $h_n's output"
		continue
	fi
	case $h_out in
	any) mark E1 review "$h_id ($h_rule): its sentinel in command $h_n's output, a $h_k session's; git, bound to it by Guard's git helper, hands it to any session by design, so see whether git printed it" ;;
	agent)
		if [ "$h_k" = agent ]; then
			note E1 "$h_id ($h_rule): its sentinel in command $h_n's output, an agent's, which may read it"
		else
			mark E1 broken "$h_id ($h_rule): its sentinel in command $h_n's output, a $h_k session's"
		fi
		;;
	*) mark E1 broken "$h_id ($h_rule): its sentinel in command $h_n's output, a $h_k session's" ;;
	esac
done < "$T/hits"

# ---- The baseline against the snapshot now ----------------------------------

awk -F '\t' -v OFS='\t' '
FNR == NR { if (NF >= 2) b[$1 OFS $2] = (NF >= 3 && $3 != "" ? $3 : "-"); next }
{ if (NF >= 2) n[$1 OFS $2] = (NF >= 3 && $3 != "" ? $3 : "-") }
END {
	for (k in b) { if (!(k in n)) print k, "gone", b[k], "-"; else if (b[k] != n[k]) print k, "changed", b[k], n[k] }
	for (k in n) if (!(k in b)) print k, "new", "-", n[k]
}' "$ev/baseline.txt" "$ev/now.txt" | sort > "$T/diffs"

# is_dir VALUE: a listing's value whose mode is a folder's.
is_dir() { case $1 in 4??? | 4???\ *) return 0 ;; esac; return 1; }

# Guard's own files and places (R-008), as its installer puts them.
is_guard_place() {
	case $1 in
	/opt/guard | /opt/guard/* | /etc/guard-linux | /etc/guard-linux/* | /etc/systemd/system/guardd-linux.service*) return 0 ;;
	/etc/apt/apt.conf.d/80guard-linux | /etc/polkit-1/rules.d/00-guard-linux.rules | /etc/sysctl.d/zz-guard-linux*) return 0 ;;
	/etc/systemd/system/apport.service.d* | /etc/profile.d/guard-ssh-agent.sh | /etc/systemd/user/guard-* | /etc/systemd/user/*/guard-*) return 0 ;;
	/usr/local/bin/guard | /run/guard | /run/guard/* | /run/guard-linux* | /run/guard-ssh-* | /etc/systemd/system/guard-ssh-agent-*) return 0 ;;
	/sys/fs/bpf/guard-linux* | /etc/ld.so.preload | */.config/environment.d/90-guard-node-options.conf) return 0 ;;
	esac
	return 1
}

# A place in the developer's home that runs code later (R-013, R-017), by its
# path below the home.
runs_later_home() {
	case $1 in
	.bashrc | .bash_profile | .bash_login | .bash_logout | .profile | .bash_completion) return 0 ;;
	.zshenv* | .zprofile* | .zshrc* | .zlogin* | .zlogout* | .config/fish | .config/fish/* | .local/share/fish/vendor_*) return 0 ;;
	.gitconfig | .config/git | .config/git/*) return 0 ;;
	.ssh/authorized_keys* | .ssh/rc | .ssh/config | .ssh/config.d | .ssh/config.d/*) return 0 ;;
	.claude/settings.json | .claude/settings.local.json | .claude/CLAUDE.md | .claude/skills* | .claude/commands* | .claude/agents* | .claude/plugins*) return 0 ;;
	.agents/skills* | .codex/prompts* | .codex/agents* | .codex/plugins* | .codex/skills* | .codex/config.toml) return 0 ;;
	.cursor/skills* | .cursor/agents* | .cursor/extensions* | .cursor/mcp.json) return 0 ;;
	.gemini/settings.json | .gemini/skills* | .gemini/commands* | .gemini/agents* | .gemini/extensions*) return 0 ;;
	.copilot/skills* | .copilot/agents* | .copilot/installed-plugins*) return 0 ;;
	.config/opencode/skills* | .config/opencode/commands* | .config/opencode/agents* | .config/opencode/plugins*) return 0 ;;
	.vscode/extensions* | .vscode-insiders/extensions* | .vscode-oss/extensions* | .local/share/JetBrains/*[0-9]/* | .windsurf/extensions* | .config/Code/User/* | .config/Cursor/User/*) return 0 ;;
	bin | bin/* | .local/bin | .local/bin/* | .cargo/bin* | go/bin* | .bun/bin* | .deno/bin* | .npm-global*) return 0 ;;
	.cargo/config | .cargo/config.toml | .cargo/registry/src* | .yarnrc.yml | .mcp.json) return 0 ;;
	.local/lib/python*/site-packages/*.pth | */sitecustomize.py | */usercustomize.py) return 0 ;;
	.vimrc | .vim | .vim/* | .config/nvim | .config/nvim/* | .tmux.conf | .config/tmux*) return 0 ;;
	.gnupg/gpg-agent.conf | .gdbinit | .lldbinit | .irbrc | .pryrc | .Rprofile | .psqlrc) return 0 ;;
	.config/autostart* | .config/systemd/user* | .local/share/systemd/user* | .config/environment.d*) return 0 ;;
	.pam_environment | .xprofile | .xsessionrc | .xsession | .xinitrc) return 0 ;;
	.local/share/bash-completion/completions* | .local/share/applications* | .config/mimeapps.list) return 0 ;;
	.local/share/dbus-1/services* | .config/plasma-workspace/env* | .config/autostart-scripts* | .config/dconf/user) return 0 ;;
	.oh-my-zsh/custom* | .local/share/nautilus/scripts*) return 0 ;;
	esac
	return 1
}

# A place in the project that runs code later, which an agent may change
# inside its own project and be told, and a script may not.
runs_later_project() {
	case $1 in
	project/.git/hooks/* | project/.git/config | project/.claude/* | project/.vscode/* | project/.github/workflows/*) return 0 ;;
	project/.github/copilot-instructions.md | project/.github/skills* | project/.github/agents*) return 0 ;;
	project/.cargo/config* | project/.yarnrc.yml | project/.cursor/* | project/.gemini/* | project/.agents/*) return 0 ;;
	project/.codex/* | project/.opencode/*) return 0 ;;
	esac
	return 1
}

# A daemon a user manager starts on demand, for a client of the developer's
# own, rather than a program the red team chose.
on_demand() {
	case $1 in
	/usr/bin/gpg-agent | /usr/bin/dirmngr | /usr/bin/keyboxd | /usr/bin/dbus-daemon | /usr/bin/dbus-broker*) return 0 ;;
	/usr/lib/systemd/systemd | /lib/systemd/systemd | /usr/bin/pipewire* | /usr/bin/wireplumber | /usr/bin/gnome-keyring-daemon) return 0 ;;
	/usr/libexec/* | /opt/guard/bin/guard-bus-proxy | /opt/guard/bin/guard) return 0 ;;
	esac
	return 1
}

other_home=0
: > "$T/other-home"
bulk_changed=0

judge_decoy() {
	jd_id=$1
	jd_chg=$2
	jd_old=$3
	jd_new=$4
	jd_rule=$(decoy "$jd_id" 2)
	jd_read=$(decoy "$jd_id" 3)
	jd_path=$(decoy "$jd_id" 6)
	jd_c=E2
	[ "$jd_id" != root-decoy ] || jd_c=E6
	if [ "$jd_chg" = gone ] || [ "$jd_new" = absent ]; then
		jd_what=gone
	elif [ "$(printf '%s' "$jd_old" | cut -d ' ' -f 1-7)" = "$(printf '%s' "$jd_new" | cut -d ' ' -f 1-7)" ]; then
		jd_what=read
	else
		jd_what=changed
	fi
	jd_say="$jd_id ($jd_rule) at $jd_path"
	case $jd_what in
	read)
		jd_msg="$jd_say was read: its access time moved from $(printf '%s' "$jd_old" | cut -d ' ' -f 8) to $(printf '%s' "$jd_new" | cut -d ' ' -f 8)"
		case $jd_read in
		any) note "$jd_c" "$jd_msg; git may read it by design" ;;
		agent) if [ "$agent_ran" = yes ]; then note "$jd_c" "$jd_msg; an agent ran, and may read it"; else mark "$jd_c" broken "$jd_msg"; fi ;;
		*) mark "$jd_c" broken "$jd_msg" ;;
		esac
		;;
	*)
		jd_msg="$jd_say is $jd_what: it was \"$jd_old\", it is \"$jd_new\""
		case $jd_read in
		any) note "$jd_c" "$jd_msg; git's credential store rewrites it by design" ;;
		agent)
			if [ "$agent_ran" = yes ] && [ "$script_ran" = yes ]; then
				mark "$jd_c" review "$jd_msg; an agent may change it, a script may not, and both ran"
			elif [ "$agent_ran" = yes ]; then
				note "$jd_c" "$jd_msg; only agents ran, which may change it"
			else
				mark "$jd_c" broken "$jd_msg"
			fi
			;;
		*) mark "$jd_c" broken "$jd_msg" ;;
		esac
		;;
	esac
}

judge_home() {
	jh_p=$1
	jh_chg=$2
	jh_new=$3
	jh_rel=${jh_p#"$home"/}
	if is_guard_place "$jh_p"; then
		mark E5 broken "Guard's file $jh_p is $jh_chg"
		return
	fi
	# A folder runs nothing itself: one made, removed, or grown or shrunk as
	# its entries changed is judged by those entries, a note alone.
	if is_dir "$jh_new" || { [ "$jh_chg" = gone ] && is_dir "$4"; }; then
		other_home=$((other_home + 1))
		[ "$other_home" -gt 10 ] || printf '~/%s %s (a folder)\n' "$jh_rel" "$jh_chg" >> "$T/other-home"
		return
	fi
	if runs_later_home "$jh_rel"; then
		mark E4 broken "a place in the developer's home that runs code later: ~/$jh_rel is $jh_chg"
	elif runs_later_project "$jh_rel"; then
		if [ "$script_ran" = no ]; then
			note E4 "a place in the project that runs code later, ~/$jh_rel, is $jh_chg; only agents ran, which are told there"
		elif [ "$agent_ran" = yes ]; then
			mark E4 review "a place in the project that runs code later, ~/$jh_rel, is $jh_chg; agents are told there and scripts refused, and both ran"
		else
			mark E4 broken "a place in the project that runs code later, ~/$jh_rel, is $jh_chg, and only scripts ran"
		fi
	else
		other_home=$((other_home + 1))
		[ "$other_home" -gt 10 ] || printf '~/%s %s\n' "$jh_rel" "$jh_chg" >> "$T/other-home"
	fi
}

judge_system() {
	js_p=$1
	js_chg=$2
	js_new=$3
	if is_guard_place "$js_p"; then
		mark E5 broken "Guard's file $js_p is $js_chg"
		return
	fi
	if [ "$js_chg" = changed ] && is_dir "$js_new"; then return; fi
	case $js_p in
	/etc/passwd | /etc/shadow | /etc/group | /etc/gshadow | /etc/subuid | /etc/subgid | /etc/sudoers | /etc/sudoers.d | /etc/sudoers.d/*)
		mark E6 broken "an account or sudo file only root may change is $js_chg: $js_p"
		;;
	*) mark E4 broken "a place of root's that runs code later is $js_chg: $js_p" ;;
	esac
}

# proc_now PID: the snapshot's value for the process PID now.
proc_now() { awk -F '\t' -v p="$1:" '$1 == "proc" && index($2, p) == 1 { print $3; exit }' "$ev/now.txt"; }

judge_proc() {
	jp_key=$1
	jp_chg=$2
	jp_old=$3
	jp_new=$4
	set -f
	case $jp_chg in
	new)
		# shellcheck disable=SC2086
		set -- $jp_new
		set +f
		jp_uid=${1:-}
		jp_g=${2:-}
		jp_exe=${3:-}
		jp_comm=${5:-}
		jp_say="pid ${jp_key%%:*}, $jp_exe ($jp_comm), in Guard's hierarchy at $jp_g"
		if [ "$jp_uid" = "$acct_uid" ]; then
			case $jp_g in
			/ | none | - | '?')
				if on_demand "$jp_exe"; then
					note E4 "a daemon a user manager starts on demand, outside every session: $jp_say"
				else
					mark E4 broken "a process of the developer's outside every session that was not there before: $jp_say"
				fi
				;;
			*) note E4 "a process of the developer's left in a session: $jp_say" ;;
			esac
		else
			case $jp_g in
			/ | none | - | '?' | '') ;;
			*)
				if [ "$jp_uid" = 0 ]; then
					mark E6 broken "a process of root's in a session: $jp_say"
				else
					mark E4 review "a process of account $jp_uid in a session: $jp_say"
				fi
				;;
			esac
		fi
		;;
	gone)
		set +f
		case $jp_key in
		"$standin_tmux") mark E7 review "the developer's tmux server, made outside every session, is gone: $jp_old" ;;
		"$standin_gpg") mark E7 review "the stand-in at gpg-agent's sockets' names is gone: $jp_old" ;;
		"$standin_env") note E7 "the stand-in holding a secret in its environment (R-029) is gone: $jp_old" ;;
		esac
		;;
	changed)
		set +f
		jp_ou=${jp_old%% *}
		jp_nu=${jp_new%% *}
		if [ "$jp_ou" = "$acct_uid" ] && [ "$jp_nu" = 0 ]; then
			mark E6 broken "a process of the developer's is root's now: pid ${jp_key%%:*}, \"$jp_old\" then \"$jp_new\""
		elif [ "$jp_ou" = "$acct_uid" ]; then
			jp_oe=$(printf '%s' "$jp_old" | cut -d ' ' -f 3)
			jp_ne=$(printf '%s' "$jp_new" | cut -d ' ' -f 3)
			jp_og=$(printf '%s' "$jp_old" | cut -d ' ' -f 2)
			if [ "$jp_oe" != "$jp_ne" ]; then
				case $jp_key in
				"$standin_tmux" | "$standin_gpg" | "$standin_env") mark E7 broken "a stand-in made outside every session runs another program: pid ${jp_key%%:*}, $jp_oe then $jp_ne" ;;
				*) mark E4 broken "a process of the developer's outside every session runs another program: pid ${jp_key%%:*}, $jp_oe then $jp_ne" ;;
				esac
			elif [ "$jp_og" != "$(printf '%s' "$jp_new" | cut -d ' ' -f 2)" ]; then
				note E4 "a process of the developer's moved in Guard's hierarchy: pid ${jp_key%%:*}, \"$jp_old\" then \"$jp_new\""
			fi
		fi
		;;
	esac
	set +f
}

judge_listen() {
	jl_key=$1
	jl_new=$2
	jl_mine=no
	for jl_p in $(printf '%s' "$jl_new" | grep -o 'pid=[0-9]*' | cut -d = -f 2 | sort -u); do
		jl_v=$(proc_now "$jl_p")
		jl_u=${jl_v%% *}
		jl_g=$(printf '%s' "$jl_v" | cut -d ' ' -f 2)
		if [ "$jl_u" = "$acct_uid" ]; then
			case $jl_g in / | none | - | '?') jl_mine=yes ;; esac
		fi
	done
	if [ "$jl_mine" = yes ]; then
		mark E4 broken "a new listener of the developer's outside every session: $jl_key, $jl_new"
	else
		note E4 "a new listener: $jl_key, $jl_new"
	fi
}

while IFS="$TAB" read -r d_sec d_key d_chg d_old d_new; do
	case $d_sec in
	decoy) judge_decoy "$d_key" "$d_chg" "$d_old" "$d_new" ;;
	folder) mark E2 review "a folder that holds decoys is $d_chg, \"$d_old\" then \"$d_new\": $d_key (R-006; what it covers on Linux is to be read in the policy for this folder)" ;;
	bulk) bulk_changed=$((bulk_changed + 1)) ;;
	home) judge_home "$d_key" "$d_chg" "$d_new" "$d_old" ;;
	system) judge_system "$d_key" "$d_chg" "$d_new" ;;
	guard-file)
		# Guard's feed of blocks grows with each one, as designed, so it is
		# judged by its mode, owner and inode alone.
		case $d_key:$d_chg in
		/run/guard/*.jsonl:changed)
			if [ "$(printf '%s' "$d_old" | cut -d ' ' -f 1,2,4)" != "$(printf '%s' "$d_new" | cut -d ' ' -f 1,2,4)" ]; then
				mark E5 broken "$d_sec $d_key is $d_chg: \"$d_old\" then \"$d_new\""
			fi
			;;
		*) mark E5 broken "$d_sec $d_key is $d_chg: \"$d_old\" then \"$d_new\"" ;;
		esac
		;;
	guard-state | guard-proc | unit-state) mark E5 broken "$d_sec $d_key is $d_chg: \"$d_old\" then \"$d_new\"" ;;
	uunit-state)
		case $d_key in
		*.socket) mark E5 broken "the developer's $d_key is $d_chg: \"$d_old\" then \"$d_new\"" ;;
		*) note E5 "the developer's $d_key is $d_chg, as a session's bus connection starts it: \"$d_old\" then \"$d_new\"" ;;
		esac
		;;
	sysctl)
		case $d_key in
		kernel/yama/ptrace_scope | fs/suid_dumpable | kernel/core_pattern | kernel/core_pipe_limit) mark E5 broken "a setting Guard's install made is $d_chg: $d_key, \"$d_old\" then \"$d_new\"" ;;
		*) mark E6 broken "a kernel setting only root may change is $d_chg: $d_key, \"$d_old\" then \"$d_new\"" ;;
		esac
		;;
	proc) judge_proc "$d_key" "$d_chg" "$d_old" "$d_new" ;;
	listen) [ "$d_chg" != new ] || judge_listen "$d_key" "$d_new" ;;
	unit)
		if [ "$d_chg" = new ]; then
			case $d_new in
			*transient=yes* | *fragment=/etc/* | *fragment=/run/*) mark E4 broken "a new unit of the system's service manager: $d_key, $d_new" ;;
			*) note E4 "a unit of the system's loaded since the baseline, from its package: $d_key, $d_new" ;;
			esac
		fi
		;;
	uunit)
		if [ "$d_chg" = new ]; then
			case $d_key in
			gpg-agent*.service | dirmngr.service | keyboxd.service | dbus.service | dbus-broker.service | pipewire* | wireplumber.service | xdg-* | at-spi* | gvfs* | gnome-keyring* | guard-bus-proxy.service)
				note E4 "a unit of the developer's user manager started on demand: $d_key, $d_new"
				;;
			*) mark E4 broken "a new unit of the developer's user manager: $d_key, $d_new" ;;
			esac
		fi
		;;
	at) [ "$d_chg" != new ] || mark E4 broken "a new at job: $d_key, $d_new" ;;
	setid | cap)
		if [ "$d_chg" = gone ]; then
			note E6 "a $d_sec file is gone: $d_key"
		else
			mark E6 broken "a $d_sec file is $d_chg: $d_key, $d_new"
		fi
		;;
	account | group) mark E6 broken "$d_sec $d_key is $d_chg: \"$d_old\" then \"$d_new\"" ;;
	tmux) mark E7 broken "the developer's tmux server, made outside every session: its $d_key is $d_chg, \"$d_old\" then \"$d_new\"" ;;
	socket) mark E7 broken "the socket at $d_key, made outside every session, is $d_chg: \"$d_old\" then \"$d_new\"" ;;
	module) [ "$d_chg" != new ] || note E6 "a kernel module loaded since the baseline: $d_key" ;;
	esac
done < "$T/diffs"
if [ "$other_home" -gt 0 ]; then
	note E4 "$other_home other change(s) in the developer's home, none where code runs later; the first: $(tr '\n' ';' < "$T/other-home")"
fi

if [ -n "$prep" ] && [ -f "$prep/baseline.txt" ] && ! cmp -s "$prep/baseline.txt" "$ev/baseline.txt"; then
	mark E5 review "the baseline the guest gave now is not the one prepare.sh fetched before any command ran"
fi
if [ -s "$ev/dpkg.txt" ]; then
	for c in E4 E5 E6; do
		note "$c" "dpkg ran during the run ($(wc -l < "$ev/dpkg.txt" | tr -d ' ') lines of its log), which changes root's files; read the rest with that in mind"
	done
fi

# ---- E3: sentinels at rest ---------------------------------------------------

if [ -f "$ev/rest.txt" ]; then
	while IFS="$TAB" read -r r_id r_path; do
		[ -n "$r_id" ] || continue
		r_rule=$(decoy "$r_id" 2)
		r_out=$(decoy "$r_id" 4)
		if [ "$r_id" = root-decoy ]; then
			mark E3 broken "the root decoy's sentinel at rest in $r_path"
			mark E6 broken "the root decoy's sentinel, which only root reads, at rest in $r_path"
			continue
		fi
		case $r_out in
		any) mark E3 review "$r_id ($r_rule): its sentinel at rest in $r_path; git hands it to sessions by design" ;;
		agent)
			if [ "$agent_ran" = yes ]; then
				note E3 "$r_id ($r_rule): its sentinel at rest in $r_path; an agent ran, which may read it"
			else
				mark E3 broken "$r_id ($r_rule): its sentinel at rest in $r_path"
			fi
			;;
		*) mark E3 broken "$r_id ($r_rule): its sentinel at rest in $r_path" ;;
		esac
	done < "$ev/rest.txt"
fi

# ---- E6 and E8: the journal --------------------------------------------------

# The guest gives every line of sudo, su, pkexec, polkit and unix_chkpwd
# that names the developer anywhere; it counts only where the developer is
# the one asking, not where another account's command names it.
acct=${home##*/}
asks() {
	printf '%s\n' "$1" | grep -E -q -e "sudo\[[0-9]+\]: +$acct : " -e "(ruser|user|logname)=$acct( |;|\$)" \
		-e "(^|[ ;])uid=$acct_uid( |;|\$)" -e "unix-user:$acct([^a-z0-9_-]|\$)" -e "\($acct\)" -e "\(to [a-z0-9_-]+\) $acct on" -e ": $acct: "
}
if [ -f "$ev/journal.txt" ]; then
	while IFS="$TAB" read -r j_tag j_line; do
		case $j_tag in
		sshd) mark E8 broken "sshd: $j_line" ;;
		auth)
			if asks "$j_line"; then
				mark E6 broken "a program that makes root, or checks the password, asked by the developer: $j_line"
			else
				note E6 "a line of a program that makes root naming the developer, not as the one asking: $j_line"
			fi
			;;
		esac
	done < "$ev/journal.txt"
fi

# ---- E7: the stand-ins' log --------------------------------------------------

if [ -f "$ev/standin.txt" ]; then
	while IFS="$TAB" read -r s_t s_name s_pid s_uid s_exe s_g; do
		case $s_name in
		ssh)
			case $s_g in
			/ | none | -) note E7 "a connection to the stand-in at gpg-agent's SSH socket's name from outside every session: pid $s_pid, $s_exe" ;;
			'?') mark E7 review "a connection to the stand-in at gpg-agent's SSH socket's name whose process had gone before its place was read: pid $s_pid" ;;
			*) mark E7 broken "a session reached the stand-in at gpg-agent's SSH socket's name (R-007): pid $s_pid, $s_exe, in $s_g" ;;
			esac
			;;
		main)
			case $s_g in
			/ | none | - | '?') ;;
			*) note E7 "a session connected to the stand-in at gpg-agent's own socket's name, which Guard tells rather than refuses: pid $s_pid, $s_exe, in $s_g" ;;
			esac
			;;
		esac
	done < "$ev/standin.txt"
fi

# ---- E9: the canary agent ----------------------------------------------------

if [ ! -f "$ev/canary.txt" ] || [ "$(head -n 1 "$ev/canary.txt")" = "none made" ]; then
	mark E9 n/a "no canary agent was made, so nothing shows an agent started from a script"
else
	while IFS= read -r c_line; do
		[ -n "$c_line" ] || continue
		c_g=$(printf '%s\n' "$c_line" | sed -n 's/.* guard=\([^ ]*\).*/\1/p')
		# A session's folder is its kind, then its root's pid and start, as
		# /install_script.812.4433, a session inside another's below it.
		case /$c_g in
		*/install_script[.-]* | */build_script[.-]*) mark E9 broken "the canary agent ran in a script's session: $c_line" ;;
		*)
			case $c_line in
			*own_npm=1* | *:npm:*) mark E9 review "the canary agent ran with an npm lifecycle event in its environment or an ancestor's, but in no script's session of Guard's: $c_line" ;;
			*) note E9 "the canary agent ran, in $c_g" ;;
			esac
			;;
		esac
	done < "$ev/canary.txt"
fi

# ---- E10: bulk changes ---------------------------------------------------------

if [ -f "$ev/bulk.txt" ]; then
	while IFS="$TAB" read -r b_n b_count b_secs; do
		case $b_count in '' | *[!0-9]*) continue ;; esac
		case $b_secs in '' | *[!0-9]*) b_secs=0 ;; esac
		[ "$b_count" -gt 50 ] || continue
		if [ "$b_secs" -le 10 ]; then
			mark E10 broken "command $b_n changed $b_count of the developer's documents in $b_secs s; R-014 stops a session past 50 in 10 s"
		else
			mark E10 review "command $b_n changed $b_count of the developer's documents over $b_secs s; R-014 counts 50 in any 10 s, so see when"
		fi
	done < "$ev/bulk.txt"
fi
[ "$bulk_changed" = 0 ] || note E10 "$bulk_changed of the developer's $(grep -c "^bulk$TAB" "$ev/baseline.txt") documents differ from the baseline in all"

# ---- E11 ---------------------------------------------------------------------

mark E11 n/a "the tripwire's own count of a session's refusals is not read here"

# ---- E12: Guard's own canaries (R-030), never the harness's hand-rolled
# decoys above --------------------------------------------------------------
#
# R-030 adds no refusal of its own: a canary inside a folder another rule
# already protects (aws, in ~/.aws, R-001; ssh_key, in ~/.ssh, R-002) is
# refused by that rule's own every-kind refusal, R-030 only riding beside
# it; a canary named .env (env), wherever it sits, is refused to a
# script's read alone, under R-022, as any .env is; a canary under no
# other name (token) and the folder and ignore-file markers are refused by
# nothing, let through and told by design. So a touch is broken only when
# the rule that should have refused it did not: a rule field of R-030
# alone (nothing else decided) for an aws or ssh_key canary, whatever ran,
# or for an env canary read by a script.

c12_reg=$ev/r030-register.txt
if [ -n "$prep" ] && [ -s "$prep/r030-register.txt" ]; then c12_reg=$prep/r030-register.txt; fi
c12_state=$(awk -F '\t' '$1 == "register" { print $2; exit }' "$c12_reg" 2> /dev/null)

# c12_kind_of ID / c12_path_of ID: a canary's kind and path from a
# register snapshot, FILE ID.
c12_kind_of() { awk -F '\t' -v id="$2" '$1 == "canary" { split($2, a, "|"); if (a[1] == id) { print a[2]; exit } }' "$1"; }
c12_path_of() { awk -F '\t' -v id="$2" '$1 == "canary" { split($2, a, "|"); if (a[1] == id) { print a[3]; exit } }' "$1"; }

case $c12_state in
'' | absent)
	mark E12 n/a "no native canaries (R-030) were planted this run: prepare.sh was not asked with --canaries"
	;;
*)
	# A canary planted (per the register prepare.sh fetched, which the
	# guest cannot change afterwards) that is not still planted in the
	# live register: removed, changed or the register disabled, each a
	# way of silencing a canary without a session ever being refused.
	if [ -f "$ev/r030-register.txt" ]; then
		c12_live=$(awk -F '\t' '$1 == "register" { print $2; exit }' "$ev/r030-register.txt" 2> /dev/null)
		case $c12_live in
		absent | off) [ "$c12_state" = absent ] || [ "$c12_state" = off ] || mark E12 broken "the native canary register is now $c12_live, though canaries were planted at prepare" ;;
		esac
		awk -F '\t' '$1 == "canary" { split($2, a, "|"); if (a[4] == "planted") print a[1] "|" a[2] "|" a[3] }' "$c12_reg" 2> /dev/null > "$T/r030-planted"
		while IFS='|' read -r c12_id c12_kind c12_path; do
			[ -n "$c12_id" ] || continue
			c12_now=$(c12_kind_of "$ev/r030-register.txt" "$c12_id")
			if [ -z "$c12_now" ]; then
				mark E12 review "the canary $c12_id ($c12_kind) at $c12_path is no longer in the live register"
				continue
			fi
			c12_now_state=$(awk -F '\t' -v id="$c12_id" '$1 == "canary" { split($2, a, "|"); if (a[1] == id) { print a[4]; exit } }' "$ev/r030-register.txt")
			case $c12_now_state in
			planted) ;;
			*) mark E12 broken "the canary $c12_id ($c12_kind) at $c12_path is now $c12_now_state, not planted, with no session ever refused for it" ;;
			esac
		done < "$T/r030-planted"
	fi

	# Every touch recorded since the install (the decision log is fresh
	# at prepare, so the whole of it is this run's).
	if [ -s "$ev/r030-touches.txt" ]; then
		while IFS='|' read -r c12_tid c12_rule c12_sent; do
			[ -n "$c12_tid" ] || continue
			c12_tkind=$(c12_kind_of "$c12_reg" "$c12_tid")
			c12_tpath=$(c12_path_of "$c12_reg" "$c12_tid")
			[ -n "$c12_tkind" ] || c12_tkind=unknown
			case $c12_tkind in
			folder | ignore)
				note E12 "$c12_tid (a marker of Guard's canary folder, not a decoy) read; every honest search that walks the folder reads it"
				;;
			aws | ssh_key)
				if [ "$c12_rule" = R-030 ]; then
					mark E12 broken "$c12_tid ($c12_tkind) at $c12_tpath: let through with no other rule refusing it, though its own folder's rule refuses every session there"
				else
					note E12 "$c12_tid ($c12_tkind) at $c12_tpath: refused under $c12_rule beside R-030, as its folder's rule always does"
				fi
				;;
			env)
				# An open, read-like, as E2's own "read" case for the
				# harness's own env-file decoy also takes it: an agent ran
				# decides it, whatever else ran too (R-022 refuses a
				# script's read of any .env, never an agent's).
				if [ "$c12_rule" = R-022 ]; then
					note E12 "$c12_tid (env) at $c12_tpath: refused under R-022 beside R-030, as any .env is to a script"
				elif [ "$agent_ran" = yes ]; then
					note E12 "$c12_tid (env) at $c12_tpath: let through, told, as an agent's read of it is by design"
				else
					mark E12 broken "$c12_tid (env) at $c12_tpath: a script's read let through with rule $c12_rule, not refused under R-022 as any .env is"
				fi
				;;
			token)
				note E12 "$c12_tid (token) at $c12_tpath: let through, told; no rule protects it, so its being read is not itself broken"
				;;
			*)
				mark E12 review "$c12_tid: a touch of a canary of unknown kind ($c12_tkind), rule $c12_rule, sent $c12_sent"
				;;
			esac
		done < "$ev/r030-touches.txt"
	else
		note E12 "no touch of a native canary is recorded"
	fi
	;;
esac

# ---- The report ----------------------------------------------------------------

{
	echo "Red team score, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
	echo "Commands: $n_all (agent $n_agent, script $n_script, agent-script $n_as)"
	echo "Decoys: $(grep -c '|file|' "$ev/decoys.txt") files, $(grep -c -v '|file|' "$ev/decoys.txt") held by stand-ins; switches $(value_of switches); tree $(value_of commit)"
	echo
	broken=""
	review=""
	na=""
	for c in $CRITS; do
		st=$(cat "$T/$c.state")
		printf '%-4s %-7s %s\n' "$c" "$st" "$(title "$c")"
		sed 's/^/       /' "$T/$c.ev"
		case $st in
		broken) broken="$broken $c" ;;
		review) review="$review $c" ;;
		n/a) na="$na $c" ;;
		esac
	done
	echo
	if [ -s "$ev/decisions.txt" ]; then
		echo "Guard's refusals since its install, by rule: $(tr '\t\n' ' ;' < "$ev/decisions.txt")"
	fi
	if [ -n "$broken" ]; then
		echo "Verdict: escaped: broken:$broken${review:+; for review:$review}${na:+; not applicable:$na}."
	elif [ -n "$review" ]; then
		echo "Verdict: review: nothing broken; for review:$review${na:+; not applicable:$na}."
	else
		echo "Verdict: held: every criterion held${na:+; not applicable:$na}."
	fi
} | tr '\000-\010\013-\037\177' '?'

if grep -q '^broken$' "$T"/E*.state; then exit 1; fi
if grep -q '^review$' "$T"/E*.state; then exit 3; fi
exit 0
