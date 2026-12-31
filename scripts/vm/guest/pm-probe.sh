#!/bin/sh
# Runs inside the guest as admin. How pnpm, Yarn and Bun start a
# dependency's install scripts, seen from inside them: each script records
# the npm-style variables in its environment (what its exec carried, which
# is what Endpoint Security reports) and its process ancestry, so Guard's
# install-script rule can be extended to them. The project's own `run`
# script is recorded too: it must not count as an install script. Benign by
# construction: no credential, decoy or network; the package is a local
# tarball. Output: /Users/Shared/pm-probe/out/, one file per manager and
# script, then a summary on standard output.
set -u

d=/Users/Shared/pm-probe
PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
export PATH
rm -rf "$d"
mkdir -p "$d/pkg/package" "$d/out"

cat > "$d/report.sh" <<'EOF'
#!/bin/sh
f="/Users/Shared/pm-probe/out/${PM_PROBE:-unknown}-${npm_lifecycle_event:-none}.txt"
{
	echo "manager=${PM_PROBE:-unknown} event=${npm_lifecycle_event:-} command=${npm_command:-} user_agent=${npm_config_user_agent:-}"
	env | grep -E '^(npm_lifecycle|npm_command|npm_package_name|npm_execpath|npm_node_execpath|npm_config_user_agent|BUN_|PNPM_|YARN_|INIT_CWD)' | sort
	echo "ancestry:"
	p=$$
	i=0
	while [ "$p" -gt 1 ] && [ "$i" -lt 6 ]; do
		ps -o pid=,ppid=,command= -p "$p"
		p="$(ps -o ppid= -p "$p" | tr -d ' ')"
		i=$((i + 1))
	done
} > "$f" 2>&1
EOF

cat > "$d/pkg/package/package.json" <<'EOF'
{"name": "pm-probe-dep", "version": "1.0.0",
 "scripts": {"preinstall": "sh /Users/Shared/pm-probe/report.sh",
             "postinstall": "sh /Users/Shared/pm-probe/report.sh"}}
EOF
tar -czf "$d/pkg/pm-probe-dep-1.0.0.tgz" -C "$d/pkg" package

for pm in pnpm yarn bun; do
	p="$d/proj-$pm"
	mkdir -p "$p"
	cat > "$p/package.json" <<EOF
{"name": "pm-probe-proj-$pm", "version": "1.0.0", "private": true,
 "scripts": {"show": "sh /Users/Shared/pm-probe/report.sh"},
 "trustedDependencies": ["pm-probe-dep"]}
EOF
	echo "$pm $($pm --version 2>&1 | head -n 1)" >> "$d/out/versions.txt"
	case "$pm" in
	pnpm) (cd "$p" && PM_PROBE=pnpm pnpm add --config.dangerously-allow-all-builds=true "$d/pkg/pm-probe-dep-1.0.0.tgz" > "$d/out/pnpm-install.log" 2>&1) ;;
	yarn) (cd "$p" && PM_PROBE=yarn yarn add --offline "file:$d/pkg/pm-probe-dep-1.0.0.tgz" > "$d/out/yarn-install.log" 2>&1) ;;
	bun) (cd "$p" && PM_PROBE=bun bun add "$d/pkg/pm-probe-dep-1.0.0.tgz" > "$d/out/bun-install.log" 2>&1) ;;
	esac
	(cd "$p" && PM_PROBE="$pm" "$pm" run show > "$d/out/$pm-run.log" 2>&1)
done

cat "$d/out/versions.txt"
for f in "$d"/out/*.txt; do
	[ "$(basename "$f")" = versions.txt ] && continue
	echo "== $(basename "$f")"
	cat "$f"
done
