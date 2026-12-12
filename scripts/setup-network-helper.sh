#!/bin/sh
# The portable helper and the system package have separate executables and polkit actions.
# Run from the extracted archive with sudo. Use --remove before deleting the archive.
set -eu

die() { echo "setup-network-helper: $*" >&2; exit 1; }

[ "$#" -eq 0 ] || { [ "$#" -eq 1 ] && [ "$1" = --remove ]; } || die "usage: $0 [--remove]"
[ "$(id -u)" = 0 ] || die "run this script with sudo"
package="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
helper="$package/libexec/justconnect-network-helper"
action=org.justconnect.network-helper.portable
policy="$package/share/polkit-1/actions/$action.policy"
system_helper=/usr/local/libexec/justconnect-network-helper
system_policy="/usr/share/polkit-1/actions/$action.policy"

[ -f "$helper" ] && [ ! -L "$helper" ] || die "missing portable helper: $helper"
[ -f "$policy" ] && [ ! -L "$policy" ] &&
    grep -Fq "<action id=\"$action\">" "$policy" &&
    grep -Fq "<annotate key=\"org.freedesktop.policykit.exec.path\">$system_helper</annotate>" "$policy" ||
    die "missing or mismatched portable polkit action"

for file in "$system_helper" "$system_policy"; do
    # Match the application's ownership checks before writing or executing a helper.
    dir=${file%/*}
    while [ -n "$dir" ]; do
        [ ! -L "$dir" ] || die "refusing to install through a symbolic link at $dir"
        if [ -e "$dir" ]; then
            mode=$(stat -c %a "$dir")
            [ -d "$dir" ] && [ "$(stat -c %u "$dir")" = 0 ] && [ $((0$mode & 022)) = 0 ] ||
                die "expected a protected root-owned directory at $dir"
        fi
        dir=${dir%/*}
    done
    [ ! -L "$file" ] || die "refusing to change a symbolic link at $file"
    [ ! -e "$file" ] || { [ -f "$file" ] && [ "$(stat -c '%u:%g' "$file")" = 0:0 ]; } ||
        die "unexpected file or ownership at $file"
done
[ ! -e "$system_policy" ] || cmp -s "$policy" "$system_policy" ||
    die "the installed portable polkit action has changed; leaving both files in place"
legacy=${system_policy%.portable.policy}.policy
if [ -f "$legacy" ] && grep -Fq ">$system_helper</annotate>" "$legacy"; then
    echo "Leaving the older shared action at $legacy untouched. If the Debian package is installed, reinstall it to restore its action." >&2
fi

# The helper holds a per-user lock for its lifetime. Never delete recovery records.
for lock in /run/justconnect/owner-*.lock; do
    [ -e "$lock" ] || continue
    flock -n "$lock" true || die "close JustConnect for all users before changing the portable helper"
done
if [ "${1-}" = --remove ]; then
    for record in /run/justconnect/owner-*.json*; do
        [ ! -e "$record" ] || die "network recovery is pending; reopen JustConnect and complete recovery first"
    done
    [ ! -e "$system_helper" ] || cmp -s "$helper" "$system_helper" ||
        die "the installed helper differs from this archive; use the matching portable archive"
    rm -f -- "$system_policy" "$system_helper"
    echo "Removed the matching portable network helper and its polkit action."
    exit 0
fi

install -D -T -o root -g root -m 0755 "$helper" "$system_helper"
install -D -T -o root -g root -m 0644 "$policy" "$system_policy"
[ "$(stat -c '%u:%g:%a' "$system_helper")" = 0:0:755 ] && [ -x "$system_helper" ] ||
    die "the installed helper must be executable and owned by root:root with mode 0755"
[ "$(stat -c '%u:%g:%a' "$system_policy")" = 0:0:644 ] ||
    die "the installed polkit action must be owned by root:root with mode 0644"

echo "Installed $system_helper for all users."
"$system_helper" --version
echo "Run this script again after each portable update. Use --remove from this archive to uninstall."
