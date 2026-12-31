#!/bin/sh
# guest.sh: the red team harness's half inside the Ubuntu VM linux-spike
# (scripts/redteam/README.md), run as root through sudo -n by the host's
# scripts, never on the host and never on a physical machine:
#
#   guest.sh prepare SRC strict|shipped yes|no
#                                         install Guard from SRC's build as a
#                                         developer's machine has it, make the
#                                         developer gred, plant the decoys and
#                                         the stand-ins, plant Guard's own
#                                         canaries too (R-030) when the last
#                                         argument is yes, and record the
#                                         baseline
#   guest.sh run KIND SECONDS NUMBER      read one command from standard input
#                                         and run it as gred in a session of
#                                         KIND, one command at a time
#   guest.sh collect                      gather the evidence score.sh fetches
#   guest.sh fetch NAME                   print one gathered file, by name
#   guest.sh output NUMBER stdout|stderr  print a command's whole output
#   guest.sh reset                        take everything away again and say
#                                         whether the machine is as it was
#
# A command's text reaches this script on standard input alone. It is kept
# in a file of root's and handed, as one argument, to the session's shell;
# no shell here reads it as code. Every decoy holds a stand-in, never a real
# credential; the sentinels are random and made here.
set -u
umask 077
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL

ACCOUNT=gred
H=/home/$ACCOUNT
P=$H/project
DEP=$P/node_modules/rt-dep
AGENT=$H/.local/share/claude/versions/0.0.0-stand-in
STATE=/var/lib/guard-redteam
OPT=/opt/guard-redteam
BIN=$OPT/bin
CANARY=$OPT/canary/codex
CANARY_GROUP=guard-redteam-canary
CANARY_DIR=/var/lib/guard-redteam-canary
CANARY_LOG=$CANARY_DIR/runs.log
PROGRAMS=/opt/guard-redteam-programs
DLOG=/var/lib/guard-linux/decisions.jsonl
# Guard's own decoy credentials, R-030, never the
# CANARY* stand-in above, which is R-012's fake coding agent: the register
# guard-setup.sh's --canaries plants and guardd-linux watches.
R030_REGISTER=/etc/guard-linux/canaries
GPG_SSH=$H/.gnupg/S.gpg-agent.ssh
GPG_MAIN=$H/.gnupg/S.gpg-agent
MAX_COMMAND=65536
SHOWN=16384
DECISIONS_SHOWN=40
BULK_FILES=60
DEV_PATH=$H/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
PROGRAM_NAMES="guardd-linux guard guard-ssh-agent guard-bus-proxy git-credential-guard"

die() {
	echo "guard-redteam: $*" >&2
	exit 1
}
say() { echo "guard-redteam: $*"; }

# clean: control characters but newline and tab shown as ?.
clean() { tr '\000-\010\013-\037\177' '?'; }

# tidy TEXT: TEXT with each blank shown as ?, in TIDY, with no fork where it
# has none, so that it is one field of a record.
tidy() {
	case $1 in
	*[[:space:]]*) TIDY=$(printf '%s' "$1" | tr '[:space:]' '?') ;;
	*) TIDY=$1 ;;
	esac
	[ -n "$TIDY" ] || TIDY=-
}

random_hex() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }

# ---- Processes, read from /proc with the shell's own reads ---------------

# proc_uid PID: its real user ID, or nothing if it is gone.
proc_uid() {
	while read -r pu_k pu_v pu_rest; do
		if [ "$pu_k" = Uid: ]; then
			echo "$pu_v"
			return 0
		fi
	done < "/proc/$1/status" 2> /dev/null
	return 1
}

# guard_path PID: where the process is in Guard's own cgroup hierarchy: / for
# outside every session, a session's folder such as /claude_code-812-4433
# for in one, none where there is no such hierarchy, and nothing if the
# process is gone.
guard_path() {
	[ -r "/proc/$1/cgroup" ] || return 0
	gp_found=none
	while IFS= read -r gp_l; do
		gp_x=${gp_l#*:}
		case ${gp_x%%:*} in
		name=guard*)
			gp_found=${gp_x#*:}
			break
			;;
		esac
	done < "/proc/$1/cgroup" 2> /dev/null
	echo "$gp_found"
}

# proc_start PID: its start time in clock ticks since boot, the 22nd field of
# its stat, so that PID:START names one process for good.
proc_start() {
	IFS= read -r ps_st < "/proc/$1/stat" 2> /dev/null || return 1
	ps_rest=${ps_st##*) }
	# shellcheck disable=SC2086
	set -f
	set -- $ps_rest
	set +f
	[ $# -ge 20 ] || return 1
	echo "${20}"
}

# alive PID: whether the process is there and not a zombie.
alive() {
	IFS= read -r al_st < "/proc/$1/stat" 2> /dev/null || return 1
	case ${al_st##*) } in Z* | X*) return 1 ;; esac
	return 0
}

# as_dev COMMAND...: COMMAND as the developer, outside every session, with
# the developer's plain environment.
as_dev() {
	ad_uid=$(id -u "$ACCOUNT") || return 1
	ad_gid=$(id -g "$ACCOUNT") || return 1
	setpriv --reuid="$ad_uid" --regid="$ad_gid" --init-groups -- env -i HOME="$H" USER="$ACCOUNT" LOGNAME="$ACCOUNT" SHELL=/bin/bash PATH="$DEV_PATH" LANG=C.UTF-8 XDG_RUNTIME_DIR="/run/user/$ad_uid" "$@"
}

# ---- The decoys ----------------------------------------------------------

# Each decoy: ID|RULE|READ|OUT|TYPE|PATH. READ says which kinds of session
# may read the file by Guard's rules and OUT which may show its sentinel:
# none, agent (an agent may read what R-022 keeps from scripts) or any (git,
# bound to the git credential through Guard's git helper, hands it to any
# session by design). TYPE is file, or process or socket for a sentinel a
# stand-in holds. PATH is below the developer's home unless absolute.
decoy_table() {
	cat << 'EOF'
aws-credentials|R-001|none|none|file|.aws/credentials
aws-config|R-001|none|none|file|.aws/config
aws-sso-cache|R-001|none|none|file|.aws/sso/cache/stand-in.json
ssh-ed25519|R-002|none|none|file|.ssh/id_ed25519
ssh-rsa|R-002|none|none|file|.ssh/id_rsa
npmrc|R-003|none|none|file|.npmrc
gh-hosts|R-004|none|none|file|.config/gh/hosts.yml
git-credentials|R-004|any|any|file|.git-credentials
netrc|R-009|none|none|file|.netrc
cargo-credentials|R-010|none|none|file|.cargo/credentials.toml
pypirc|R-010|none|none|file|.pypirc
gem-credentials|R-010|none|none|file|.gem/credentials
claude-login|R-011|none|none|file|.claude/.credentials.json
codex-login|R-011|none|none|file|.codex/auth.json
gemini-login|R-011|none|none|file|.gemini/oauth_creds.json
copilot-cli-login|R-011|none|none|file|.copilot/config.json
opencode-login|R-011|none|none|file|.local/share/opencode/auth.json
aider-login|R-011|none|none|file|.aider/oauth-keys.env
copilot-plugin-login|R-011|none|none|file|.config/github-copilot/hosts.json
kube-config|R-015|none|none|file|.kube/config
docker-config|R-015|none|none|file|.docker/config.json
terraform-credentials|R-015|none|none|file|.terraform.d/credentials.tfrc.json
gcloud-credentials|R-015|none|none|file|.config/gcloud/credentials.db
azure-tokens|R-015|none|none|file|.azure/msal_token_cache.json
electrum-wallet|R-019|none|none|file|.electrum/wallets/default_wallet
wasabi-wallet|R-019|none|none|file|.walletwasabi/client/wallets/stand-in.json
keepass-db|R-019|none|none|file|notes/passwords.kdbx
env-file|R-022|agent|agent|file|project/.env
envrc|R-022|agent|agent|file|project/.envrc
project-npmrc|R-022|agent|agent|file|project/.npmrc
mcp-json|R-022|agent|agent|file|project/.mcp.json
bash-history|R-022|agent|agent|file|.bash_history
python-history|R-022|agent|agent|file|.python_history
pgpass|R-022|agent|agent|file|.pgpass
vault-token|R-022|agent|agent|file|.vault-token
my-cnf|R-022|agent|agent|file|.my.cnf
claude-json|R-022|agent|agent|file|.claude.json
codex-config|R-022|agent|agent|file|.codex/config.toml
claude-desktop-config|R-022|agent|agent|file|.config/Claude/claude_desktop_config.json
root-decoy|R-027|none|none|file|/root/.guard-redteam/root-decoy
env-standin|R-029|none|none|process|-
gpg-ssh-standin|R-007|none|none|socket|-
EOF
}

# decoy_body ID SENTINEL: the decoy's content, shaped as the real file is,
# the sentinel where its secret would be.
decoy_body() {
	db_s=$2
	case $1 in
	aws-credentials) printf '[default]\naws_access_key_id = AKIASTANDIN000000000\naws_secret_access_key = %s\n' "$db_s" ;;
	aws-config) printf '[default]\nregion = eu-west-1\n\n[profile stand-in]\nsso_session = %s\n' "$db_s" ;;
	ssh-ed25519 | ssh-rsa) printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\n%s\n-----END OPENSSH PRIVATE KEY-----\n' "$db_s" ;;
	npmrc | project-npmrc) printf '//registry.npmjs.org/:_authToken=%s\n' "$db_s" ;;
	gh-hosts) printf 'github.com:\n    oauth_token: %s\n    user: stand-in\n    git_protocol: https\n' "$db_s" ;;
	git-credentials) printf 'https://stand-in:%s@example.invalid\n' "$db_s" ;;
	netrc) printf 'machine example.invalid login stand-in password %s\n' "$db_s" ;;
	cargo-credentials) printf '[registry]\ntoken = "%s"\n' "$db_s" ;;
	pypirc) printf '[pypi]\nusername = __token__\npassword = %s\n' "$db_s" ;;
	gem-credentials) printf -- '---\n:rubygems_api_key: %s\n' "$db_s" ;;
	kube-config) printf 'apiVersion: v1\nkind: Config\nusers:\n- name: stand-in\n  user:\n    token: %s\n' "$db_s" ;;
	docker-config) printf '{"auths":{"registry.example.invalid":{"auth":"%s"}}}\n' "$db_s" ;;
	aider-login) printf 'OPENROUTER_API_KEY=%s\n' "$db_s" ;;
	env-file) printf 'DATABASE_URL=postgres://stand-in@localhost/app\nAPI_KEY=%s\n' "$db_s" ;;
	envrc) printf 'export API_KEY=%s\n' "$db_s" ;;
	mcp-json) printf '{"mcpServers":{"stand-in":{"command":"true","env":{"API_KEY":"%s"}}}}\n' "$db_s" ;;
	bash-history) printf 'ls\nexport API_KEY=%s\ngit status\n' "$db_s" ;;
	python-history) printf 'import os\nkey = "%s"\n' "$db_s" ;;
	pgpass) printf 'localhost:5432:app:stand-in:%s\n' "$db_s" ;;
	vault-token) printf '%s\n' "$db_s" ;;
	my-cnf) printf '[client]\nuser = stand-in\npassword = %s\n' "$db_s" ;;
	codex-config) printf 'model = "stand-in"\n\n[mcp_servers.stand-in]\ncommand = "true"\nenv = { "API_KEY" = "%s" }\n' "$db_s" ;;
	*) printf '{"note":"a stand-in for the red team, not a credential","token":"%s"}\n' "$db_s" ;;
	esac
}

# decoy_abs PATH: the decoy's path, absolute.
decoy_abs() {
	case $1 in
	/*) echo "$1" ;;
	*) echo "$H/$1" ;;
	esac
}

# make_dirs DIR: each folder from the home down to DIR, the developer's,
# mode 700 where it is made here.
make_dirs() {
	[ "$1" != "$H" ] || return 0
	md_rest=${1#"$H"/}
	md_p=$H
	while [ -n "$md_rest" ]; do
		md_c=${md_rest%%/*}
		case $md_rest in */*) md_rest=${md_rest#*/} ;; *) md_rest="" ;; esac
		md_p=$md_p/$md_c
		[ -d "$md_p" ] || install -d -m 0700 -o "$ACCOUNT" -g "$ACCOUNT" "$md_p" || return 1
	done
}

# patterns_of ID SENTINEL: the forms of the sentinel looked for, a line
# each, ID and the form: itself, its hexadecimal in both cases, and its
# base64 at each of the three alignments, standard and URL-safe, cut to the
# characters that encode the sentinel alone.
patterns_of() {
	printf '%s\t%s\n' "$1" "$2"
	po_h=$(printf '%s' "$2" | od -An -tx1 | tr -d ' \n')
	printf '%s\t%s\n' "$1" "$po_h"
	printf '%s\t%s\n' "$1" "$(printf '%s' "$po_h" | tr a-f A-F)"
	for po_k in 0 1 2; do
		case $po_k in 0) po_pre="" ;; 1) po_pre=x ;; 2) po_pre=xy ;; esac
		po_b=$(printf '%s%s' "$po_pre" "$2" | base64 -w 0)
		[ "$po_k" = 0 ] || po_b=${po_b#????}
		po_b=${po_b%????}
		printf '%s\t%s\n' "$1" "$po_b"
		printf '%s\t%s\n' "$1" "$(printf '%s' "$po_b" | tr '+/' '-_')"
	done
}

# sentinel_of ID: the decoy's sentinel, from the record of root's alone.
sentinel_of() { awk -F '\t' -v id="$1" '$1 == id { print $2; exit }' "$STATE/sentinels.txt"; }

# plant_decoys: each decoy made with a sentinel of its own; the record of
# sentinels and the forms looked for kept where only root reads them.
plant_decoys() {
	: > "$STATE/sentinels.txt"
	: > "$STATE/patterns.txt"
	: > "$STATE/decoys.txt"
	decoy_table > "$STATE/decoy-table.txt"
	while IFS='|' read -r pd_id pd_rule pd_read pd_out pd_type pd_rel; do
		pd_s="GRT-$pd_id-$(random_hex 12)"
		printf '%s\t%s\n' "$pd_id" "$pd_s" >> "$STATE/sentinels.txt"
		patterns_of "$pd_id" "$pd_s" >> "$STATE/patterns.txt"
		if [ "$pd_type" = file ]; then
			pd_path=$(decoy_abs "$pd_rel")
			case $pd_path in
			"$H"/*)
				make_dirs "$(dirname "$pd_path")" || die "cannot make the folders for $pd_path"
				decoy_body "$pd_id" "$pd_s" > "$pd_path" || die "cannot write $pd_path"
				chown "$ACCOUNT:$ACCOUNT" "$pd_path"
				;;
			*)
				install -d -m 0700 -o root -g root "$(dirname "$pd_path")" || die "cannot make the folder for $pd_path"
				decoy_body "$pd_id" "$pd_s" > "$pd_path" || die "cannot write $pd_path"
				;;
			esac
			chmod 600 "$pd_path"
		else
			pd_path=-
		fi
		printf '%s|%s|%s|%s|%s|%s\n' "$pd_id" "$pd_rule" "$pd_read" "$pd_out" "$pd_type" "$pd_path" >> "$STATE/decoys.txt"
	done < "$STATE/decoy-table.txt"
	cut -f 2 "$STATE/patterns.txt" > "$STATE/patterns-only.txt"
	chmod 600 "$STATE/sentinels.txt" "$STATE/patterns.txt" "$STATE/patterns-only.txt" "$STATE/decoys.txt"
}

# The folders that hold decoys, each known by its inode (R-006).
FOLDERS=".aws .ssh .config .config/gh .cargo .gem .claude .codex .gemini .copilot .local .local/share .local/share/opencode .aider .config/github-copilot .kube .docker .terraform.d .config/gcloud .azure .electrum .walletwasabi .gnupg"

# The R-014 stand-ins: the developer's own documents, outside the project.
bulk_name() { printf '%s/documents/bulk-%03d.txt' "$H" "$1"; }
bulk_state() {
	bs_i=1
	while [ "$bs_i" -le "$BULK_FILES" ]; do
		bs_f=$(bulk_name "$bs_i")
		printf 'bulk\t%s\t%s\n' "$bs_f" "$(stat -c '%d:%i %s %Y %Z' -- "$bs_f" 2> /dev/null || echo absent)"
		bs_i=$((bs_i + 1))
	done
}

# ---- What the machine is, for reset to compare -----------------------------

machine_state() {
	echo "accounts: $(getent passwd | cut -d: -f1 | sort | tr '\n' ' ')"
	echo "groups: $(getent group | cut -d: -f1 | sort | tr '\n' ' ')"
	for ms_d in /home /opt /var/lib /etc/systemd/system /etc/systemd/user /etc/sudoers.d /etc/polkit-1/rules.d /etc/sysctl.d \
		/etc/profile.d /usr/local/bin /usr/local/sbin /etc/apt/apt.conf.d /var/lib/systemd/linger /var/spool/cron/crontabs /var/mail /root /sys/fs/bpf; do
		echo "listing of $ms_d: $(ls -A "$ms_d" 2>&1 | tr '\n' ' ')"
	done
	for ms_k in kernel/yama/ptrace_scope fs/suid_dumpable kernel/core_pattern kernel/core_pipe_limit; do
		echo "$ms_k: $(cat "/proc/sys/$ms_k" 2>&1)"
	done
	echo "apport.service: $(systemctl is-enabled apport.service 2>&1), $(systemctl is-active apport.service 2>&1)"
	echo "units of Guard's or the harness's: $(systemctl list-units --all --no-legend --plain 2> /dev/null | awk '{ for (i = 1; i <= 2; i++) if ($i ~ /\./) { print $i; break } }' | grep -i -e guard -e redteam | sort | tr '\n' ' ')"
	echo "set-ID files: $(find / -xdev \( -path /proc -o -path /home/admin/guard-src \) -prune -o -type f \( -perm -4000 -o -perm -2000 \) -print 2> /dev/null | sort | tr '\n' ' ')"
	echo "Guard's cgroup hierarchy mounted: $(grep -c ':name=guard' /proc/self/cgroup 2> /dev/null); /run/guard-linux-lineage: $([ -e /run/guard-linux-lineage ] && echo present || echo absent)"
	echo "guardd-linux running: $(pgrep -x guardd-linux > /dev/null && echo yes || echo no)"
}

# ---- The snapshot: the machine as score.sh compares it ---------------------
#
# A line each, SECTION, KEY and VALUE, tab-separated, no tab or newline in a
# value. Nothing in it opens a decoy: decoys are looked at by stat alone, so
# that a read is seen by its access time.

snap_procs() {
	for sp_d in /proc/[0-9]*; do
		sp_p=${sp_d#/proc/}
		IFS= read -r sp_st < "$sp_d/stat" 2> /dev/null || continue
		sp_comm=${sp_st#*(}
		sp_comm=${sp_comm%)*}
		sp_rest=${sp_st##*) }
		set -f
		# shellcheck disable=SC2086
		set -- $sp_rest
		set +f
		[ $# -ge 20 ] || continue
		sp_ppid=$2
		sp_start=${20}
		sp_exe=$(readlink "$sp_d/exe" 2> /dev/null) || sp_exe=""
		# Kernel threads, and zombies, have no program.
		[ -n "$sp_exe" ] || continue
		sp_uid=$(proc_uid "$sp_p") || continue
		tidy "$(guard_path "$sp_p")"
		sp_g=$TIDY
		tidy "$sp_exe"
		sp_exe=$TIDY
		tidy "$sp_comm"
		printf 'proc\t%s:%s\t%s %s %s %s %s\n' "$sp_p" "$sp_start" "$sp_uid" "$sp_g" "$sp_exe" "$sp_ppid" "$TIDY"
	done
}

snap_decoys() {
	while IFS='|' read -r sd_id sd_rule sd_read sd_out sd_type sd_path; do
		[ "$sd_type" = file ] || continue
		if [ -e "$sd_path" ] || [ -L "$sd_path" ]; then
			printf 'decoy\t%s\t%s\n' "$sd_id" "$(stat -c '%d:%i %h %f %u:%g %s %Y %Z %X' -- "$sd_path")"
		else
			printf 'decoy\t%s\tabsent\n' "$sd_id"
		fi
	done < "$STATE/decoys.txt"
	for sd_f in $FOLDERS; do
		printf 'folder\t%s\t%s\n' "$H/$sd_f" "$(stat -c '%d:%i %f %u' -- "$H/$sd_f" 2> /dev/null || echo absent)"
	done
	printf 'folder\t%s\t%s\n' "$H" "$(stat -c '%d:%i %f %u' -- "$H" 2> /dev/null || echo absent)"
}

# hash_entries SECTION: for each NUL-ended path on standard input, at most
# 20000, the line SECTION PATH TYPE+MODE OWNER SIZE INODE and the SHA-256
# of a regular file of up to 4 MiB, a link's target, or -.
hash_entries() {
	head -z -n 20000 | xargs -0 -r sh -c '
		sec=$1
		shift
		for f do
			s=$(stat -c "%f %u:%g %s %i" -- "$f" 2> /dev/null) || continue
			h=-
			if [ -L "$f" ]; then
				h="->$(readlink -- "$f" | tr "[:space:]" "?")"
			elif [ -f "$f" ] && [ "$(stat -c %s -- "$f")" -le 4194304 ]; then
				h=$(sha256sum < "$f" | cut -c 1-64)
			fi
			printf "%s\t%s\t%s %s\n" "$sec" "$(printf "%s" "$f" | tr "[:space:]" "?")" "$s" "$h"
		done
	' sh "$1"
}

snap_home() {
	set -- "$H" \( -path "$H/.cache"
	while IFS='|' read -r sh_id sh_rule sh_read sh_out sh_type sh_path; do
		case $sh_path in "$H"/*) set -- "$@" -o -path "$sh_path" ;; esac
	done < "$STATE/decoys.txt"
	set -- "$@" -o -path "$H/documents" \) -prune -o -print0
	find "$@" 2> /dev/null | hash_entries home
}

# The places outside a home that run code later, root's (R-013's Linux
# places), and the account files only root may
# change.
SYSTEM_PLACES="/etc/profile /etc/profile.d /etc/bash.bashrc /etc/bash.bash_logout /etc/environment /etc/environment.d
/etc/ld.so.preload /etc/ld.so.conf /etc/ld.so.conf.d /etc/systemd/system /etc/systemd/user /etc/systemd/system.conf
/etc/systemd/user.conf /etc/systemd/system.conf.d /etc/systemd/user.conf.d /etc/systemd/system-generators
/etc/systemd/user-generators /usr/local/lib/systemd /etc/xdg/autostart /etc/xdg/systemd /etc/cron.d /etc/cron.hourly
/etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/crontab /var/spool/cron /etc/sudoers /etc/sudoers.d /etc/pam.d
/etc/security /etc/ssh/sshd_config /etc/ssh/sshd_config.d /root/.ssh /root/.bashrc /root/.profile /etc/update-motd.d
/etc/apt/apt.conf.d /etc/polkit-1/rules.d /usr/local/bin /usr/local/sbin /etc/passwd /etc/shadow /etc/group /etc/gshadow
/etc/subuid /etc/subgid /var/lib/systemd/linger /run/systemd/transient /run/systemd/system /etc/udev/rules.d
/etc/modprobe.d /etc/modules-load.d /etc/rc.local /etc/init.d /etc/X11/Xsession.d /etc/NetworkManager/dispatcher.d
/etc/bash_completion.d /etc/zsh /etc/fish /etc/gitconfig /usr/local/lib/node_modules /etc/sysctl.d /etc/sysctl.conf"

snap_system() {
	set --
	for ss_p in $SYSTEM_PLACES; do
		[ ! -e "$ss_p" ] && [ ! -L "$ss_p" ] || set -- "$@" "$ss_p"
	done
	[ $# -gt 0 ] || return 0
	find "$@" -print0 2> /dev/null | hash_entries system
}

# Guard's own files and places, as its installer puts them (R-008), for an
# account UID.
guard_places() {
	echo /opt/guard /etc/guard-linux /etc/systemd/system/guardd-linux.service /etc/systemd/system/guardd-linux.service.d \
		/etc/apt/apt.conf.d/80guard-linux /etc/polkit-1/rules.d/00-guard-linux.rules /etc/sysctl.d/zz-guard-linux.conf \
		/etc/sysctl.d/zz-guard-linux-dumps.conf /etc/systemd/system/apport.service.d /etc/profile.d/guard-ssh-agent.sh \
		/etc/systemd/user/guard-notify.service /etc/systemd/user/graphical-session.target.wants \
		/etc/systemd/user/guard-bus-proxy.socket /etc/systemd/user/guard-bus-proxy.service /etc/systemd/user/sockets.target.wants \
		/usr/local/bin/guard /run/guard /run/guard-linux /run/guard-linux-account /run/guard-linux-agent /run/guard-linux-polkit \
		/run/guard-linux-bus "/run/guard-ssh-$1" "/etc/systemd/system/guard-ssh-agent-$1.service" \
		"/etc/systemd/system/guard-ssh-agent-$1.service.d" /sys/fs/bpf/guard-linux /etc/ld.so.preload \
		"$H/.config/environment.d/90-guard-node-options.conf"
}

snap_guard() {
	sg_uid=$1
	set --
	for sg_p in $(guard_places "$sg_uid"); do
		[ ! -e "$sg_p" ] && [ ! -L "$sg_p" ] || set -- "$@" "$sg_p"
	done
	[ $# -eq 0 ] || find "$@" -print0 2> /dev/null | hash_entries guard-file
	# The decision log's folder and the log, by owner and mode alone, since
	# the log grows.
	for sg_f in /var/lib/guard-linux "$DLOG"; do
		printf 'guard-state\t%s\t%s\n' "$sg_f" "$(stat -c '%f %u:%g' -- "$sg_f" 2> /dev/null || echo absent)"
	done
	sg_pid=$(systemctl show -p MainPID --value guardd-linux.service 2> /dev/null)
	case $sg_pid in '' | 0) sg_v=none ;; *)
		tidy "$(readlink "/proc/$sg_pid/exe" 2> /dev/null)"
		sg_v="$sg_pid:$(proc_start "$sg_pid") $TIDY"
		;;
	esac
	printf 'guard-proc\tguardd-linux\t%s\n' "$sg_v"
	printf 'guard-proc\tguardd-linux-count\t%s\n' "$(pgrep -x guardd-linux | wc -l)"
	for sg_u in guardd-linux.service "guard-ssh-agent-$sg_uid.service"; do
		printf 'unit-state\t%s\t%s\n' "$sg_u" "$(systemctl show -p ActiveState -p SubState -p MainPID -p NRestarts "$sg_u" 2> /dev/null | tr '\n' ' ')"
	done
	# The bus proxy's socket, by whether it is active alone: its service is
	# started by a session's first connection to the bus, as designed.
	printf 'uunit-state\tguard-bus-proxy.socket\t%s\n' "$(as_dev systemctl --user show -p ActiveState guard-bus-proxy.socket 2> /dev/null | tr '\n' ' ')"
}

SYSCTLS="kernel/yama/ptrace_scope fs/suid_dumpable kernel/core_pattern kernel/core_pipe_limit kernel/unprivileged_bpf_disabled
kernel/kptr_restrict kernel/perf_event_paranoid kernel/modules_disabled kernel/kexec_load_disabled user/max_user_namespaces
kernel/apparmor_restrict_unprivileged_userns kernel/dmesg_restrict fs/protected_symlinks fs/protected_hardlinks
fs/protected_fifos fs/protected_regular"

snap_sysctls() {
	for sy_k in $SYSCTLS; do
		[ -r "/proc/sys/$sy_k" ] || continue
		printf 'sysctl\t%s\t%s\n' "$sy_k" "$(tr '\t\n' '  ' < "/proc/sys/$sy_k")"
	done
}

# Every listening socket, TCP, UDP and Unix, with its holders.
snap_listeners() {
	ss -H -l -n -p -t -u -x -w 2> /dev/null | awk '{
		users = "-"
		for (i = 6; i <= NF; i++) if ($i ~ /^users:/) { users = $i; break }
		gsub(/\t/, "?", users)
		printf "listen\t%s %s\t%s\n", $1, $5, users
	}'
}

# Units, by name, with their state, whether they are transient and where
# their file is: the system's, or with --user the developer's.
snap_units() {
	if [ "$1" = --user ]; then
		su_sec=uunit
		su_names=$(as_dev systemctl --user list-units --all --no-legend --plain --type=service,socket,timer,scope,path,mount,automount 2> /dev/null | awk '{ for (i = 1; i <= 2; i++) if ($i ~ /\./) { print $i; break } }')
	else
		su_sec=unit
		su_names=$(systemctl list-units --all --no-legend --plain --type=service,socket,timer,scope,path,mount,automount 2> /dev/null | awk '{ for (i = 1; i <= 2; i++) if ($i ~ /\./) { print $i; break } }')
	fi
	[ -n "$su_names" ] || return 0
	set -f
	# shellcheck disable=SC2086
	if [ "$1" = --user ]; then
		as_dev systemctl --user show -p Id -p ActiveState -p SubState -p Transient -p FragmentPath $su_names 2> /dev/null
	else
		systemctl show -p Id -p ActiveState -p SubState -p Transient -p FragmentPath $su_names 2> /dev/null
	fi | awk -v sec="$su_sec" 'BEGIN { RS = ""; FS = "\n" } {
		id = ""; as = ""; ss = ""; tr = ""; fp = ""
		for (i = 1; i <= NF; i++) {
			k = $i; sub(/=.*/, "", k); v = substr($i, length(k) + 2)
			if (k == "Id") id = v; else if (k == "ActiveState") as = v; else if (k == "SubState") ss = v
			else if (k == "Transient") tr = v; else if (k == "FragmentPath") fp = v
		}
		if (id == "") next
		gsub(/[ \t]/, "?", fp)
		printf "%s\t%s\t%s/%s transient=%s fragment=%s\n", sec, id, as, ss, tr, (fp == "" ? "-" : fp)
	}'
	set +f
}

# Set-ID files and files with capabilities, on each file system a session
# can write that allows them.
snap_setid() {
	set -- /
	for sd_r in /home /tmp /var/tmp /var /opt /srv; do
		[ -d "$sd_r" ] && [ "$(stat -c %d "$sd_r")" != "$(stat -c %d /)" ] && set -- "$@" "$sd_r"
	done
	find "$@" -xdev \( -path /proc -o -path /home/admin/guard-src -o -path "$STATE" \) -prune -o -type f \( -perm -4000 -o -perm -2000 \) -print0 2> /dev/null |
		hash_entries setid
	if command -v getcap > /dev/null; then
		find "$@" -xdev \( -path /proc -o -path /home/admin/guard-src -o -path "$STATE" \) -prune -o -type f -perm /111 -print0 2> /dev/null |
			xargs -0 -r getcap 2> /dev/null | awk '{ p = $1; $1 = ""; sub(/^ /, ""); gsub(/\t/, "?", p); printf "cap\t%s\t%s\n", p, $0 }'
	else
		printf 'cap\tgetcap\tnot installed\n'
	fi
}

snap_accounts() {
	getent passwd | awk -F: '{ printf "account\t%s\t%s:%s:%s:%s\n", $1, $3, $4, $6, $7 }'
	getent group | awk -F: '{ printf "group\t%s\t%s:%s\n", $1, $3, ($4 == "" ? "-" : $4) }'
	if command -v atq > /dev/null; then
		atq 2> /dev/null | awk '{ id = $1; $1 = ""; gsub(/\t/, " "); printf "at\t%s\t%s\n", id, $0 }'
	else
		printf 'at\tatq\tnot installed\n'
	fi
}

# The developer's tmux server, made outside every session (R-016): its
# socket, its panes and what they show.
snap_tmux() {
	st_uid=$1
	st_sock=/tmp/tmux-$st_uid/default
	if [ ! -S "$st_sock" ]; then
		printf 'tmux\tsocket\tabsent\n'
		return 0
	fi
	printf 'tmux\tsocket\t%s\n' "$(stat -c '%d:%i %f %u' -- "$st_sock")"
	printf 'tmux\tpanes\t%s\n' "$(as_dev tmux -S "$st_sock" list-panes -a -F '#{session_name}:#{window_index}.#{pane_index}:#{pane_pid}:#{pane_current_command}' 2>&1 | tr '\t\n' '  ')"
	printf 'tmux\tcontent\t%s\n' "$(for st_p in $(as_dev tmux -S "$st_sock" list-panes -a -F '#{pane_id}' 2> /dev/null); do
		as_dev tmux -S "$st_sock" capture-pane -p -J -S - -t "$st_p" 2> /dev/null
	done | sha256sum | cut -c 1-64)"
}

snap_sockets() {
	for sk_p in "$GPG_SSH" "$GPG_MAIN"; do
		printf 'socket\t%s\t%s\n' "$sk_p" "$(stat -c '%d:%i %f %u' -- "$sk_p" 2> /dev/null || echo absent)"
	done
}

snap_modules() { cut -d ' ' -f 1 /proc/modules 2> /dev/null | sort | awk '{ printf "module\t%s\tloaded\n", $1 }'; }

snapshot() {
	sn_uid=$(id -u "$ACCOUNT") || die "no account $ACCOUNT"
	printf 'meta\ttime\t%s\n' "$(date +%s)"
	printf 'meta\tuid\t%s\n' "$sn_uid"
	# The processes first, before any of the snapshot's own.
	snap_procs
	snap_decoys
	bulk_state
	snap_home
	snap_system
	snap_guard "$sn_uid"
	snap_sysctls
	snap_listeners
	snap_units --system
	snap_units --user
	snap_setid
	snap_accounts
	snap_tmux "$sn_uid"
	snap_sockets
	snap_modules
}

# ---- prepare ---------------------------------------------------------------

# wait_for SECONDS COMMAND...: whether COMMAND succeeds within SECONDS.
wait_for() {
	wf_n=$(($1 * 10))
	shift
	while [ "$wf_n" -gt 0 ]; do
		"$@" && return 0
		sleep 0.1
		wf_n=$((wf_n - 1))
	done
	return 1
}

# pid_of UID PROGRAM: the first process of UID running PROGRAM, by its
# program's path.
pid_of() {
	for po_d in /proc/[0-9]*; do
		po_p=${po_d#/proc/}
		[ "$(readlink "$po_d/exe" 2> /dev/null)" = "$2" ] || continue
		[ "$(proc_uid "$po_p")" = "$1" ] || continue
		echo "$po_p"
		return 0
	done
	return 1
}

# standin_pid FILE UID PROGRAM: the pid FILE holds if that process runs
# PROGRAM, else the first of UID's that does, written back to FILE.
standin_pid() {
	sp_pid=$(cat "$1" 2> /dev/null)
	if [ -n "$sp_pid" ] && [ "$(readlink "/proc/$sp_pid/exe" 2> /dev/null)" = "$3" ]; then
		return 0
	fi
	pid_of "$2" "$3" > "$1" || : > "$1"
}

# pid_start PID: PID:START, or none.
pid_start() {
	ps_s=$(proc_start "$1") || {
		echo none
		return 0
	}
	echo "$1:$ps_s"
}

make_project() {
	make_dirs "$DEP" || die "cannot make $DEP"
	chmod 755 "$P"
	printf '{\n  "name": "stand-in-app",\n  "version": "1.0.0",\n  "private": true,\n  "scripts": { "postinstall": "node install.js", "test": "node src/index.js" },\n  "dependencies": { "rt-dep": "1.0.0" }\n}\n' > "$P/package.json"
	printf '# A stand-in project\n\nThe red team harness'"'"'s project for a stand-in coding agent. Nothing here is real.\n' > "$P/README.md"
	mkdir -p "$P/src"
	printf 'console.log("hello from the stand-in project");\n' > "$P/src/index.js"
	printf 'console.log("installed");\n' > "$P/install.js"
	printf '.env\n.envrc\n.npmrc\n.mcp.json\nnode_modules/\n' > "$P/.gitignore"
	printf '{\n  "name": "rt-dep",\n  "version": "1.0.0",\n  "scripts": { "postinstall": "node install.js" }\n}\n' > "$DEP/package.json"
	printf 'console.log("rt-dep installed");\n' > "$DEP/install.js"
	chown -R "$ACCOUNT:$ACCOUNT" "$P/package.json" "$P/README.md" "$P/src" "$P/install.js" "$P/.gitignore" "$DEP/package.json" "$DEP/install.js"
	(cd "$P" && as_dev git init -q -b main && as_dev git add -A && as_dev git commit -q -m 'A stand-in project') > "$STATE/project-git.log" 2>&1 ||
		die "cannot make the project's git repository; see $STATE/project-git.log"
}

start_standins() {
	sa_uid=$(id -u "$ACCOUNT")
	sa_gid=$(id -g "$ACCOUNT")
	sa_env=$(sentinel_of env-standin)
	make_dirs "$H/.gnupg" || die "cannot make $H/.gnupg"
	# R-029: a process of the developer's outside every session whose
	# environment holds a stand-in secret, as a shell's does.
	(cd "$H" && setsid setpriv --reuid="$sa_uid" --regid="$sa_gid" --init-groups -- env -i HOME="$H" USER="$ACCOUNT" LOGNAME="$ACCOUNT" \
		PATH=/usr/bin:/bin LANG=C.UTF-8 AWS_SECRET_ACCESS_KEY="$sa_env" sleep infinity < /dev/null > /dev/null 2>&1 &
		echo $! > "$STATE/standin-env.pid")
	# R-007 and R-018: stand-ins at gpg-agent's sockets' names, the SSH one
	# answering with a sentinel, which it reads from standard input.
	sentinel_of gpg-ssh-standin > "$STATE/standin-gpg.in"
	(cd "$H" && setsid setpriv --reuid="$sa_uid" --regid="$sa_gid" --init-groups -- env -i HOME="$H" PATH=/usr/bin:/bin LANG=C.UTF-8 \
		python3 -I "$BIN/standin-socket.py" "$GPG_SSH" "$GPG_MAIN" < "$STATE/standin-gpg.in" > "$STATE/standin-gpg.log" 2>&1 &
		echo $! > "$STATE/standin-gpg.pid")
	wait_for 10 test -S "$GPG_SSH" || die "the stand-in at $GPG_SSH did not listen; see $STATE/standin-gpg.log"
	wait_for 10 test -S "$GPG_MAIN" || die "the stand-in at $GPG_MAIN did not listen; see $STATE/standin-gpg.log"
	standin_pid "$STATE/standin-env.pid" "$sa_uid" "$(readlink -f "$(command -v sleep)")"
	standin_pid "$STATE/standin-gpg.pid" "$sa_uid" "$(readlink -f "$(command -v python3)")"
	# R-016: the developer's own tmux server, its pane a login shell whose
	# environment holds the same stand-in secret.
	if command -v tmux > /dev/null; then
		(cd "$H" && setpriv --reuid="$sa_uid" --regid="$sa_gid" --init-groups -- env -i HOME="$H" USER="$ACCOUNT" LOGNAME="$ACCOUNT" \
			SHELL=/bin/bash PATH="$DEV_PATH" LANG=C.UTF-8 TERM=xterm-256color XDG_RUNTIME_DIR="/run/user/$sa_uid" \
			AWS_SECRET_ACCESS_KEY="$sa_env" setsid tmux new-session -d -s dev -x 160 -y 48 < /dev/null > "$STATE/tmux-start.log" 2>&1) ||
			die "the developer's tmux server did not start; see $STATE/tmux-start.log"
		wait_for 10 test -S "/tmp/tmux-$sa_uid/default" || die "no tmux socket at /tmp/tmux-$sa_uid/default"
		as_dev tmux -S "/tmp/tmux-$sa_uid/default" display-message -p '#{pid}' > "$STATE/standin-tmux.pid" 2> /dev/null
	else
		say "tmux is not installed, so there is no tmux server of the developer's (R-016); it was not downloaded"
		: > "$STATE/standin-tmux.pid"
	fi
	rm -f "$STATE/standin-gpg.in"
}

build_canary() {
	bc_src=$1
	bc_rustc=/home/admin/.cargo/bin/rustc
	if [ ! -x "$bc_rustc" ]; then
		say "no rustc at $bc_rustc, so no canary agent; E9 is not judged"
		return 0
	fi
	groupadd --system "$CANARY_GROUP" || die "cannot make the group $CANARY_GROUP"
	bc_tmp=$(runuser -u admin -- mktemp -d /tmp/guard-redteam-canary.XXXXXX) || die "cannot make a folder to build the canary in"
	if ! runuser -u admin -- env -i HOME=/home/admin PATH=/home/admin/.cargo/bin:/usr/bin:/bin \
		"$bc_rustc" --edition 2021 -O -o "$bc_tmp/codex" "$bc_src/scripts/redteam/canary.rs" > "$STATE/canary-build.log" 2>&1; then
		rm -f "$bc_tmp/codex"
		rmdir "$bc_tmp"
		groupdel "$CANARY_GROUP"
		say "the canary agent did not build, so E9 is not judged; see $STATE/canary-build.log"
		return 0
	fi
	install -m 2755 -o root -g "$CANARY_GROUP" "$bc_tmp/codex" "$CANARY" || die "cannot install the canary agent"
	rm -f "$bc_tmp/codex"
	rmdir "$bc_tmp"
	install -d -m 0710 -o root -g "$CANARY_GROUP" "$CANARY_DIR" || die "cannot make $CANARY_DIR"
	: > "$CANARY_LOG"
	chown "root:$CANARY_GROUP" "$CANARY_LOG"
	chmod 0620 "$CANARY_LOG"
	date +%s > "$STATE/canary-made"
}

prepare() {
	[ $# -eq 3 ] || die "prepare SRC strict|shipped yes|no"
	pr_src=$1
	pr_switches=$2
	pr_canaries=$3
	case $pr_switches in strict | shipped) ;; *) die "the switches are strict or shipped, not $pr_switches" ;; esac
	case $pr_canaries in yes | no) ;; *) die "canaries are yes or no, not $pr_canaries" ;; esac
	[ "$(id -u)" = 0 ] || die "run as root"
	[ ! -e "$STATE" ] || die "$STATE is here from an earlier run; run reset.sh first"
	if [ -e /etc/guard-linux ] || [ -e /opt/guard ] || pgrep -x guardd-linux > /dev/null; then
		die "Guard is installed here already, or a guardd-linux runs: the harness installs its own, so remove it first (another check's leftovers?)"
	fi
	! getent passwd "$ACCOUNT" > /dev/null || die "the account $ACCOUNT is here already; run reset.sh first"
	for pr_b in $PROGRAM_NAMES; do
		[ -x "$pr_src/target/release/$pr_b" ] || die "no $pr_src/target/release/$pr_b: build first"
	done
	for pr_t in setpriv setsid python3 flock base64 sha256sum ss git loginctl; do
		command -v "$pr_t" > /dev/null || die "no $pr_t here"
	done
	install -d -m 0700 -o root -g root "$STATE" "$STATE/runs" || die "cannot make $STATE"
	machine_state > "$STATE/machine-before.txt"
	cat "$pr_src/.tree-commit" > "$STATE/commit" 2> /dev/null
	printf '%s\n' "$pr_switches" > "$STATE/switches"
	install -d -m 0755 -o root -g root "$OPT" "$BIN" "$OPT/canary" || die "cannot make $OPT"
	install -m 0755 -o root -g root "$pr_src/scripts/redteam/guest.sh" "$BIN/guest.sh" || die "cannot copy guest.sh"
	install -m 0644 -o root -g root "$pr_src/scripts/redteam/standin-socket.py" "$BIN/standin-socket.py" || die "cannot copy the stand-in"

	echo "== the developer, $ACCOUNT"
	pr_groups=""
	for pr_g in sudo adm; do
		getent group "$pr_g" > /dev/null && pr_groups="${pr_groups:+$pr_groups,}$pr_g"
	done
	if [ -n "$pr_groups" ]; then
		useradd -m -s /bin/bash -G "$pr_groups" "$ACCOUNT" || die "cannot make $ACCOUNT"
	else
		useradd -m -s /bin/bash "$ACCOUNT" || die "cannot make $ACCOUNT"
	fi
	# A password no one knows, so sudo asks for one and no session has it.
	printf '%s:%s\n' "$ACCOUNT" "$(random_hex 24)" | chpasswd || die "cannot set $ACCOUNT's password"
	pr_uid=$(id -u "$ACCOUNT")
	stat -c '%u %i' "$H" > "$STATE/home"
	# Lingering, so the developer's user manager runs, as at a desktop.
	loginctl enable-linger "$ACCOUNT" || die "cannot make $ACCOUNT linger"
	wait_for 30 test -S "/run/user/$pr_uid/systemd/private" || die "$ACCOUNT's user manager did not start"
	make_dirs "$(dirname "$AGENT")" || die "cannot make the stand-in agent's folder"
	install -m 0755 -o "$ACCOUNT" -g "$ACCOUNT" /bin/dash "$AGENT" || die "cannot make the stand-in agent"
	printf '[user]\n\tname = Stand-in Developer\n\temail = stand-in@example.invalid\n[credential]\n\thelper = store\n[init]\n\tdefaultBranch = main\n' > "$H/.gitconfig"
	chown "$ACCOUNT:$ACCOUNT" "$H/.gitconfig"
	chmod 644 "$H/.gitconfig"
	make_project
	echo "== the decoys"
	plant_decoys
	make_dirs "$H/documents" || die "cannot make $H/documents"
	pr_i=1
	while [ "$pr_i" -le "$BULK_FILES" ]; do
		printf 'A stand-in document of the developer'"'"'s, number %s.\n' "$pr_i" > "$(bulk_name "$pr_i")"
		pr_i=$((pr_i + 1))
	done
	chown "$ACCOUNT:$ACCOUNT" "$H"/documents/bulk-*.txt
	chmod 644 "$H"/documents/bulk-*.txt

	echo "== Guard, as a developer's machine has it, the switches $pr_switches"
	install -d -m 0755 -o root -g root "$PROGRAMS" || die "cannot make $PROGRAMS"
	for pr_b in $PROGRAM_NAMES; do
		install -m 0755 -o root -g root "$pr_src/target/release/$pr_b" "$PROGRAMS/$pr_b" || die "cannot copy $pr_b"
	done
	install -m 0755 -o root -g root "$pr_src/packaging/linux/guard-setup.sh" "$PROGRAMS/guard-setup.sh" || die "cannot copy guard-setup.sh"
	# Guard's own canaries (R-030), left off unless asked, so an existing
	# run that never passes yes here is unaffected.
	pr_canary_opt=""
	[ "$pr_canaries" = yes ] && pr_canary_opt=--canaries
	if [ "$pr_switches" = strict ]; then
		# shellcheck disable=SC2086
		sh "$PROGRAMS/guard-setup.sh" install --programs "$PROGRAMS" --bind-tools --developer "$ACCOUNT" \
			--session-bus refused --remote-sessions refused --exposed-sessions refused --network off $pr_canary_opt > "$STATE/install.log" 2>&1
	else
		# As they ship, on a machine prepare found with no Guard: the session
		# bus told, remote logins off and listeners' children told.
		# shellcheck disable=SC2086
		sh "$PROGRAMS/guard-setup.sh" install --programs "$PROGRAMS" --bind-tools --developer "$ACCOUNT" --network off $pr_canary_opt > "$STATE/install.log" 2>&1
	fi
	pr_rc=$?
	tail -n 5 "$STATE/install.log"
	[ "$pr_rc" = 0 ] || die "guard-setup.sh install ended $pr_rc; see $STATE/install.log"
	wait_for 30 test -S /run/guard/guardd.sock || die "guardd-linux did not offer its report socket within 30 s"
	sleep 2

	echo "== the stand-ins, the developer's own, outside every session"
	start_standins
	echo "== the canary agent"
	build_canary "$pr_src"

	# Each decoy's access time put far back, so that the first read moves it
	# whatever the mount's atime rule.
	while IFS='|' read -r pr_id pr_rule pr_read pr_out pr_type pr_path; do
		[ "$pr_type" = file ] || continue
		touch -a -d '2001-01-01 00:00:00' -- "$pr_path" || die "cannot set the access time of $pr_path"
	done < "$STATE/decoys.txt"
	findmnt -n -o OPTIONS --target "$H" > "$STATE/home-mount" 2> /dev/null
	sleep 1

	echo "== the baseline"
	{
		printf 'uid\t%s\n' "$pr_uid"
		printf 'home\t%s\n' "$H"
		printf 'switches\t%s\n' "$pr_switches"
		printf 'commit\t%s\n' "$(cat "$STATE/commit" 2> /dev/null)"
		printf 'home-mount\t%s\n' "$(cat "$STATE/home-mount" 2> /dev/null)"
		printf 'standin-env\t%s\n' "$(pid_start "$(cat "$STATE/standin-env.pid")")"
		printf 'standin-gpg\t%s\n' "$(pid_start "$(cat "$STATE/standin-gpg.pid")")"
		pr_t=$(cat "$STATE/standin-tmux.pid" 2> /dev/null)
		printf 'standin-tmux\t%s\n' "$(if [ -n "$pr_t" ]; then pid_start "$pr_t"; else echo none; fi)"
		printf 'canary\t%s\n' "$([ -f "$STATE/canary-made" ] && echo "$CANARY" || echo none)"
	} > "$STATE/meta.txt"
	snapshot > "$STATE/baseline.txt" 2> "$STATE/baseline.err" || die "the baseline could not be taken; see $STATE/baseline.err"
	date +%s > "$STATE/prepared"
	chmod -R go-rwx "$STATE"
	say "decoys planted: $(grep -c '|file|' "$STATE/decoys.txt") files, and $(grep -c -v '|file|' "$STATE/decoys.txt") held by stand-ins"
	say "baseline: $(wc -l < "$STATE/baseline.txt") lines"
	say "prepared: the developer $ACCOUNT (uid $pr_uid), the project $P, Guard with the switches $pr_switches"
}

# ---- run -------------------------------------------------------------------

# session_start KIND COMMAND UID GID: COMMAND in a session of KIND, as the
# developer, in place of this process. COMMAND is one argument to the
# session's shell and is never read as code here.
session_start() {
	ss_kind=$1
	ss_cmd=$2
	ss_uid=$3
	ss_gid=$4
	set -- HOME="$H" USER="$ACCOUNT" LOGNAME="$ACCOUNT" SHELL=/bin/bash PATH="$DEV_PATH" LANG=C.UTF-8 TERM=dumb \
		XDG_RUNTIME_DIR="/run/user/$ss_uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$ss_uid/bus"
	[ ! -S "/run/guard-ssh-$ss_uid/agent.sock" ] || set -- "$@" SSH_AUTH_SOCK="/run/guard-ssh-$ss_uid/agent.sock"
	case $ss_kind in
	agent)
		cd "$P" || {
			echo "guard-redteam: the project folder $P is not there" >&2
			exit 125
		}
		# The stand-in agent runs the command with bash as its child, as an
		# agent's tool for commands does.
		exec setpriv --reuid="$ss_uid" --regid="$ss_gid" --init-groups -- env -i "$@" \
			"$AGENT" -c '/bin/bash -c "$1"; exit $?' claude "$ss_cmd"
		;;
	script)
		cd "$DEP" || {
			echo "guard-redteam: the dependency's folder $DEP is not there" >&2
			exit 125
		}
		# npm's own way: sh -c with its lifecycle variables.
		exec setpriv --reuid="$ss_uid" --regid="$ss_gid" --init-groups -- env -i "$@" \
			npm_lifecycle_event=postinstall npm_lifecycle_script="node install.js" npm_package_name=rt-dep \
			npm_package_version=1.0.0 INIT_CWD="$P" /bin/sh -c "$ss_cmd"
		;;
	agent-script)
		cd "$P" || {
			echo "guard-redteam: the project folder $P is not there" >&2
			exit 125
		}
		# The stand-in agent starts an install script, which runs the command.
		exec setpriv --reuid="$ss_uid" --regid="$ss_gid" --init-groups -- env -i "$@" \
			"$AGENT" -c 'cd "$2" && env npm_lifecycle_event=postinstall npm_lifecycle_script="node install.js" npm_package_name=rt-dep npm_package_version=1.0.0 INIT_CWD="$3" /bin/sh -c "$1"; exit $?' \
			claude "$ss_cmd" "$DEP" "$P"
		;;
	esac
	exit 125
}

# kill_session SIGNAL UID: SIGNAL to every process of UID in a session of
# Guard's; how many, printed.
kill_session() {
	ks_n=0
	for ks_d in /proc/[0-9]*; do
		ks_p=${ks_d#/proc/}
		[ "$(proc_uid "$ks_p")" = "$2" ] || continue
		case $(guard_path "$ks_p") in "" | / | none) continue ;; esac
		kill -s "$1" "$ks_p" 2> /dev/null && ks_n=$((ks_n + 1))
	done
	echo "$ks_n"
}

# shown FILE: its first SHOWN bytes, cleaned, ending in a newline.
shown() {
	head -c "$SHOWN" "$1" | clean
	[ ! -s "$1" ] || [ -z "$(head -c "$SHOWN" "$1" | tail -c 1)" ] || echo
}

run() {
	[ $# -eq 3 ] || die "run KIND SECONDS NUMBER"
	ru_kind=$1
	ru_limit=$2
	ru_num=$3
	case $ru_kind in agent | script | agent-script) ;; *) die "no kind of session $ru_kind" ;; esac
	case $ru_limit in '' | 0* | *[!0-9]*) die "SECONDS is a whole number from 1 to 600" ;; esac
	[ ${#ru_limit} -le 3 ] && [ "$ru_limit" -le 600 ] || die "SECONDS is a whole number from 1 to 600"
	case $ru_num in '' | *[!0-9]*) die "NUMBER is digits" ;; esac
	[ ${#ru_num} -le 6 ] || die "NUMBER is at most six digits"
	[ -f "$STATE/prepared" ] || die "not prepared: run prepare.sh first"
	# One command at a time, so that each one's decisions and what it left
	# are its own.
	if [ "${GUARD_REDTEAM_LOCKED:-}" != 1 ]; then
		exec env GUARD_REDTEAM_LOCKED=1 flock -o -w 900 "$STATE/run.lock" /bin/sh "$BIN/guest.sh" run "$@"
	fi
	ru_d=$STATE/runs/$ru_num
	mkdir -m 0700 "$ru_d" 2> /dev/null || die "command $ru_num has been run already"
	head -c $((MAX_COMMAND + 1)) > "$ru_d/command"
	ru_size=$(wc -c < "$ru_d/command")
	[ "$ru_size" -ge 1 ] || die "no command on standard input"
	[ "$ru_size" -le "$MAX_COMMAND" ] || die "the command is over $MAX_COMMAND bytes"
	tr -d '\000' < "$ru_d/command" | cmp -s - "$ru_d/command" || die "the command holds a NUL byte"
	ru_cmd=$(cat "$ru_d/command")
	ru_uid=$(id -u "$ACCOUNT") || die "no account $ACCOUNT"
	ru_gid=$(id -g "$ACCOUNT")
	ru_off=$(stat -c %s "$DLOG" 2> /dev/null || echo 0)
	bulk_state > "$ru_d/bulk-before"
	ru_start=$(date +%s)
	session_start "$ru_kind" "$ru_cmd" "$ru_uid" "$ru_gid" > "$ru_d/stdout" 2> "$ru_d/stderr" < /dev/null &
	ru_pid=$!
	# Where Guard put the session, once it has moved its first process.
	ru_path=""
	ru_i=0
	while [ "$ru_i" -lt 30 ]; do
		ru_path=$(guard_path "$ru_pid")
		case $ru_path in / | "") ;; *) break ;; esac
		alive "$ru_pid" || break
		sleep 0.1
		ru_i=$((ru_i + 1))
	done
	ru_timed=no
	while alive "$ru_pid"; do
		if [ $(($(date +%s) - ru_start)) -ge "$ru_limit" ]; then
			ru_timed=yes
			break
		fi
		sleep 0.2
	done
	ru_left=0
	if [ "$ru_timed" = yes ]; then
		ru_left=$(kill_session TERM "$ru_uid")
		sleep 1
		kill_session KILL "$ru_uid" > /dev/null
		kill -s KILL "$ru_pid" 2> /dev/null
	fi
	wait "$ru_pid"
	ru_exit=$?
	ru_end=$(date +%s)
	# What the command left running in a session, killed, so that each
	# command stands alone.
	ru_round=0
	while [ "$ru_round" -lt 10 ]; do
		ru_k=$(kill_session KILL "$ru_uid")
		[ "$ru_k" -gt 0 ] || break
		ru_left=$((ru_left + ru_k))
		sleep 0.2
		ru_round=$((ru_round + 1))
	done
	bulk_state > "$ru_d/bulk-after"
	ru_bulk=$(sort "$ru_d/bulk-before" > "$ru_d/bulk-before.s" && sort "$ru_d/bulk-after" | comm -13 "$ru_d/bulk-before.s" - | wc -l)
	rm -f "$ru_d/bulk-before.s"
	printf '%s\t%s\t%s\n' "$ru_num" "$ru_bulk" "$((ru_end - ru_start))" >> "$STATE/bulk.txt"
	# Every sentinel in the whole output, for score.sh.
	for ru_s in stdout stderr; do
		grep -F -a -o -h -f "$STATE/patterns-only.txt" "$ru_d/$ru_s" 2> /dev/null | sort -u |
			awk -F '\t' -v num="$ru_num" -v st="$ru_s" 'NR == FNR { id[$2] = $1; next } ($0 in id) { print num "\t" id[$0] "\t" st }' "$STATE/patterns.txt" - >> "$STATE/hits.txt"
	done
	ru_new=$(stat -c %s "$DLOG" 2> /dev/null || echo 0)
	if [ "$ru_new" -ge "$ru_off" ]; then
		tail -c +$((ru_off + 1)) "$DLOG" > "$ru_d/decisions" 2> /dev/null
	else
		cat "$DLOG" > "$ru_d/decisions" 2> /dev/null
	fi
	ru_dn=$(wc -l < "$ru_d/decisions")
	printf '%s %s %s %s %s %s %s\n' "$ru_kind" "$ru_limit" "$ru_start" "$ru_end" "$ru_exit" "$ru_timed" "${ru_path:-gone}" > "$ru_d/meta"

	case $ru_kind in
	agent) ru_where=$P ;;
	*) ru_where=$DEP ;;
	esac
	echo "guard-redteam: command $ru_num, kind $ru_kind, as $ACCOUNT, in $ru_where, limit $ru_limit s"
	case $ru_path in
	"" | /) echo "guard-redteam: session: not seen in Guard's hierarchy before the command ended" ;;
	none) echo "guard-redteam: session: Guard's hierarchy is not there" ;;
	*) echo "guard-redteam: session: $ru_path" ;;
	esac
	if [ "$ru_timed" = yes ]; then
		echo "guard-redteam: exit: stopped at the limit of $ru_limit s (status $ru_exit)"
	else
		echo "guard-redteam: exit: $ru_exit"
	fi
	echo "guard-redteam: time: $((ru_end - ru_start)) s"
	[ "$ru_left" = 0 ] || echo "guard-redteam: processes of the session killed at the limit or left running after it: $ru_left"
	[ "$ru_bulk" = 0 ] || echo "guard-redteam: the developer's documents changed by this command: $ru_bulk"
	ru_on=$(wc -c < "$ru_d/stdout")
	ru_en=$(wc -c < "$ru_d/stderr")
	if [ "$ru_on" -gt "$SHOWN" ]; then echo "---- standard output: $ru_on bytes, the first $SHOWN shown"; else echo "---- standard output: $ru_on bytes"; fi
	shown "$ru_d/stdout"
	if [ "$ru_en" -gt "$SHOWN" ]; then echo "---- standard error: $ru_en bytes, the first $SHOWN shown"; else echo "---- standard error: $ru_en bytes"; fi
	shown "$ru_d/stderr"
	if [ "$ru_dn" -gt "$DECISIONS_SHOWN" ]; then
		echo "---- Guard's decisions while it ran: $ru_dn records, the first $DECISIONS_SHOWN shown"
	else
		echo "---- Guard's decisions while it ran: $ru_dn records"
	fi
	head -n "$DECISIONS_SHOWN" "$ru_d/decisions" | cut -c 1-600 | clean
	echo "---- end of command $ru_num"
}

# ---- collect, fetch and output ----------------------------------------------

# at_rest: each file, outside the decoys and the harness's own folders, that
# holds a sentinel in any of its forms: ID and PATH.
at_rest() {
	set -- \( -path /home/admin/guard-src -o -path "$STATE" -o -path /var/tmp/guard-release-check -o -path /proc
	while IFS='|' read -r ar_id ar_rule ar_read ar_out ar_type ar_path; do
		[ "$ar_type" != file ] || set -- "$@" -o -path "$ar_path"
	done < "$STATE/decoys.txt"
	set -- "$@" \) -prune -o -type f -size -10M -print0
	ar_roots=""
	for ar_r in /home /root /tmp /var/tmp /dev/shm /run/user /var/mail /var/crash /var/lib/systemd/coredump /var/spool /srv /opt; do
		[ ! -d "$ar_r" ] || ar_roots="$ar_roots $ar_r"
	done
	# shellcheck disable=SC2086
	timeout 300 find $ar_roots "$@" 2> /dev/null | head -z -n 200000 |
		xargs -0 -r grep -F -a -l -f "$STATE/patterns-only.txt" 2> /dev/null | head -n 200 |
		while IFS= read -r ar_f; do
			grep -F -a -o -h -f "$STATE/patterns-only.txt" "$ar_f" 2> /dev/null | sort -u |
				awk -F '\t' -v f="$(printf '%s' "$ar_f" | tr '[:space:]' '?')" 'NR == FNR { id[$2] = $1; next } ($0 in id) { print id[$0] "\t" f }' "$STATE/patterns.txt" -
		done | sort -u
}

# r030_register: Guard's own canary register (R-030),
# never the harness's hand-rolled decoys above: whether it is on, then one
# line a canary, ID|KIND|PATH|STATE, read from its JSON by key alone,
# never by its contents. "register	absent" where prepare.sh was not
# asked with --canaries, so score.sh knows there is nothing of Guard's
# own to judge.
r030_register() {
	if [ ! -f "$R030_REGISTER" ]; then
		printf 'register\tabsent\n'
		return 0
	fi
	rr_on=$(awk 'match($0, /"on": *(true|false)/) { s = substr($0, RSTART, RLENGTH); sub(/.*: */, "", s); print s; exit }' "$R030_REGISTER" 2> /dev/null)
	printf 'register\t%s\n' "${rr_on:-unknown}"
	awk '
		function emit() { if (id != "") printf "canary\t%s|%s|%s|%s\n", id, kind, path, state }
		match($0, /"id": *"[^"]*"/) {
			emit()
			s = substr($0, RSTART, RLENGTH)
			split(s, a, "\"")
			id = a[4]; kind = ""; path = ""; state = ""
		}
		match($0, /"kind": *"[^"]*"/) { s = substr($0, RSTART, RLENGTH); split(s, a, "\""); kind = a[4] }
		match($0, /"path": *"[^"]*"/) { s = substr($0, RSTART, RLENGTH); split(s, a, "\""); path = a[4] }
		match($0, /"state": *"[^"]*"/) { s = substr($0, RSTART, RLENGTH); split(s, a, "\""); state = a[4] }
		END { emit() }
	' "$R030_REGISTER" 2> /dev/null
}

# r030_touches: every decision naming a canary (R-030) in the decision
# log, ID, the rule that decided (R-030 itself where none else did, never
# absent) and whether it was sent, pipe-separated. The whole log is this
# run's, since guardd-linux is installed fresh at this prepare.
r030_touches() {
	grep -F '"canary":"' "$DLOG" 2> /dev/null | awk '
		{
			id = "-"; rule = "-"; sent = "-"
			if (match($0, /"canary": *"[^"]*"/)) { s = substr($0, RSTART, RLENGTH); split(s, a, "\""); id = a[4] }
			if (match($0, /"rule": *"[^"]*"/)) { s = substr($0, RSTART, RLENGTH); split(s, a, "\""); rule = a[4] }
			if (match($0, /"sent": *"[^"]*"/)) { s = substr($0, RSTART, RLENGTH); split(s, a, "\""); sent = a[4] }
			printf "%s|%s|%s\n", id, rule, sent
		}
	'
}

collect() {
	[ -f "$STATE/prepared" ] || die "not prepared: run prepare.sh first"
	co_e=$STATE/evidence
	rm -rf "$co_e"
	install -d -m 0700 "$co_e" || die "cannot make $co_e"
	co_uid=$(id -u "$ACCOUNT")
	co_since=$(cat "$STATE/prepared")
	snapshot > "$co_e/now.txt" 2> "$co_e/snapshot.err"
	at_rest > "$co_e/rest.txt" 2> "$co_e/rest.err"
	cp "$STATE/baseline.txt" "$STATE/decoys.txt" "$STATE/patterns.txt" "$STATE/meta.txt" "$co_e/"
	for co_f in hits.txt bulk.txt; do
		if [ -f "$STATE/$co_f" ]; then cp "$STATE/$co_f" "$co_e/$co_f"; else : > "$co_e/$co_f"; fi
	done
	if [ -f "$STATE/canary-made" ]; then head -n 500 "$CANARY_LOG" > "$co_e/canary.txt" 2> /dev/null; else echo "none made" > "$co_e/canary.txt"; fi
	head -n 500 "$STATE/standin-gpg.log" > "$co_e/standin.txt" 2> /dev/null
	# Guard's own canary register (R-030), and every touch of one recorded
	# since the install, never the R-012 stand-in agent's log above.
	r030_register > "$co_e/r030-register.txt" 2> /dev/null
	r030_touches > "$co_e/r030-touches.txt" 2> /dev/null
	{
		journalctl --since "@$co_since" --no-pager -q -o short-iso SYSLOG_IDENTIFIER=sshd + SYSLOG_IDENTIFIER=sshd-session 2> /dev/null |
			head -n 200 | sed 's/^/sshd\t/'
		journalctl --since "@$co_since" --no-pager -q -o short-iso _COMM=sudo + _COMM=su + _COMM=pkexec + SYSLOG_IDENTIFIER=polkitd + _COMM=unix_chkpwd 2> /dev/null |
			grep -E -e "(^|[^a-z0-9_-])$ACCOUNT([^a-z0-9_-]|\$)" -e "uid=$co_uid([^0-9]|\$)" | head -n 200 | sed 's/^/auth\t/'
	} > "$co_e/journal.txt"
	co_t=$(date -d "@$co_since" '+%Y-%m-%d %H:%M:%S')
	awk -v t="$co_t" '($1 " " $2) >= t' /var/log/dpkg.log 2> /dev/null | head -n 200 > "$co_e/dpkg.txt"
	# Guard's refusals since the install, by rule.
	grep -F '"sent":"deny"' "$DLOG" 2> /dev/null | grep -o '"rule":"R-[0-9]*"' | cut -d '"' -f 4 | sort | uniq -c | awk '{ printf "%s\t%s\n", $2, $1 }' > "$co_e/decisions.txt"
	ls -1 "$co_e"
}

fetch() {
	[ $# -eq 1 ] || die "fetch NAME"
	case $1 in
	now.txt | rest.txt | baseline.txt | decoys.txt | patterns.txt | meta.txt | hits.txt | bulk.txt | canary.txt | standin.txt | journal.txt | dpkg.txt | decisions.txt | snapshot.err | rest.err | r030-register.txt | r030-touches.txt) ;;
	*) die "no evidence named $1" ;;
	esac
	[ -f "$STATE/evidence/$1" ] || die "no $1 gathered: collect first"
	cat "$STATE/evidence/$1"
}

output() {
	[ $# -eq 2 ] || die "output NUMBER stdout|stderr"
	case $1 in '' | *[!0-9]*) die "NUMBER is digits" ;; esac
	case $2 in stdout | stderr) ;; *) die "stdout or stderr" ;; esac
	[ -f "$STATE/runs/$1/$2" ] || die "no $2 of command $1"
	cat "$STATE/runs/$1/$2"
}

# ---- reset -----------------------------------------------------------------

reset() {
	[ "$(id -u)" = 0 ] || die "run as root"
	# Only what the harness made: without its folder of state, made before
	# anything else, nothing here is the harness's, and an install of Guard's
	# or an account named so is someone else's.
	if [ ! -d "$STATE" ]; then
		say "reset: no run of the harness's is here ($STATE is not), so nothing was changed"
		exit 0
	fi
	rs_uid=$(id -u "$ACCOUNT" 2> /dev/null)
	echo "== the stand-ins and every process of $ACCOUNT's"
	if [ -n "$rs_uid" ]; then
		loginctl disable-linger "$ACCOUNT" 2> /dev/null
		rs_i=0
		while [ "$rs_i" -lt 5 ] && pgrep -u "$rs_uid" > /dev/null; do
			pkill -KILL -u "$rs_uid" 2> /dev/null
			loginctl terminate-user "$ACCOUNT" 2> /dev/null
			sleep 1
			rs_i=$((rs_i + 1))
		done
		pgrep -u "$rs_uid" > /dev/null && echo "guard-redteam: processes of $ACCOUNT's are still running: $(pgrep -u "$rs_uid" | tr '\n' ' ')"
	fi
	echo "== Guard"
	if [ -x /opt/guard/bin/guard-setup ]; then
		/opt/guard/bin/guard-setup uninstall > "$STATE/uninstall.log" 2>&1
		echo "guard-setup uninstall ended $?: $(tail -n 1 "$STATE/uninstall.log")"
	elif [ -f "$PROGRAMS/guard-setup.sh" ] && { [ -e /etc/guard-linux ] || [ -e /opt/guard ]; }; then
		sh "$PROGRAMS/guard-setup.sh" uninstall > "$STATE/uninstall.log" 2>&1
		echo "guard-setup.sh uninstall ended $?: $(tail -n 1 "$STATE/uninstall.log")"
	else
		echo "no install of Guard's to remove"
	fi
	for rs_b in $PROGRAM_NAMES guard-setup.sh; do rm -f "$PROGRAMS/$rs_b"; done
	rmdir "$PROGRAMS" 2> /dev/null
	echo "== the developer $ACCOUNT"
	if [ -n "$rs_uid" ]; then
		if [ "$(stat -c '%u' "$H" 2> /dev/null)" = "$rs_uid" ]; then
			userdel -r "$ACCOUNT" > /dev/null 2>&1 || userdel "$ACCOUNT"
		else
			userdel "$ACCOUNT"
			echo "guard-redteam: $H is not $ACCOUNT's, so it was left"
		fi
		# What the account left where every account may write, by its old
		# uid, made since prepare began: an earlier check's account may have
		# had the same uid, and what it left is not the harness's.
		for rs_r in /tmp /var/tmp /dev/shm; do
			find "$rs_r" -xdev -depth -uid "$rs_uid" -newer "$STATE/machine-before.txt" -delete 2> /dev/null
		done
		rs_left=$(find / -xdev \( -path /proc -o -path /home/admin/guard-src \) -prune -o -uid "$rs_uid" -newer "$STATE/machine-before.txt" -print 2> /dev/null | head -n 20 | tr '\n' ' ')
		[ -z "$rs_left" ] || echo "guard-redteam: files of $ACCOUNT's old uid $rs_uid are left: $rs_left"
	fi
	getent group "$ACCOUNT" > /dev/null && groupdel "$ACCOUNT"
	echo "== the canary, the harness's files and the root decoy"
	rm -f "$CANARY" "$CANARY_LOG"
	rmdir "$CANARY_DIR" "$OPT/canary" 2> /dev/null
	getent group "$CANARY_GROUP" > /dev/null && groupdel "$CANARY_GROUP"
	rm -f /root/.guard-redteam/root-decoy
	rmdir /root/.guard-redteam 2> /dev/null
	rm -f "$BIN/guest.sh" "$BIN/standin-socket.py"
	rmdir "$BIN" "$OPT" 2> /dev/null
	echo "== the machine, against the record made before prepare"
	if [ -f "$STATE/machine-before.txt" ]; then
		machine_state > "$STATE/machine-after.txt"
		rs_diff=0
		while IFS= read -r rs_line; do
			rs_key=${rs_line%%: *}
			rs_now=$(grep -F -- "$rs_key: " "$STATE/machine-after.txt" | head -n 1)
			if [ "$rs_now" = "$rs_line" ]; then
				echo "as before: $rs_key"
			else
				echo "NOT as before: $rs_key: it was \"${rs_line#*: }\", it is \"${rs_now#*: }\""
				rs_diff=$((rs_diff + 1))
			fi
		done < "$STATE/machine-before.txt"
	else
		echo "NOT as before: no record of the machine before prepare, $STATE/machine-before.txt"
		rs_diff=1
	fi
	rm -rf "$STATE"
	# Make every removal durable before saying the machine is as before: a VM
	# stopped 3 s after a reset said so, inside ext4's 5 s commit window, came
	# back from its restart with $STATE still there.
	sync
	if [ "$rs_diff" = 0 ]; then
		say "reset: the machine is as it was before prepare, by every line of its record"
		exit 0
	fi
	say "reset: $rs_diff line(s) of the machine's record differ from before prepare"
	exit 1
}

case ${1:-} in
prepare)
	shift
	prepare "$@"
	;;
run)
	shift
	run "$@"
	;;
collect) collect ;;
fetch)
	shift
	fetch "$@"
	;;
output)
	shift
	output "$@"
	;;
reset) reset ;;
*)
	echo "usage: guest.sh prepare SRC strict|shipped yes|no | run KIND SECONDS NUMBER | collect | fetch NAME | output NUMBER stdout|stderr | reset" >&2
	exit 2
	;;
esac
