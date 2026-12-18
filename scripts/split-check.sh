#!/bin/sh
# Run as the desktop user after logging in. Reads host facts and records
# observations. Only the operator's own actions in the desktop can edit a rule.
set -eu

usage() {
    echo 'Usage: scripts/split-check.sh plasma|hyprland-conf|hyprland-lua' >&2
    exit 2
}

[ "$#" -eq 1 ] || usage
case "$1" in
    plasma) package=snitch-kde ;;
    hyprland-conf|hyprland-lua) package=snitch-hyprland ;;
    *) usage ;;
esac
[ "$(id -u)" != 0 ] || { echo 'Run as your desktop user.' >&2; exit 2; }

installed() {
    dpkg-query -W -f='${db:Status-Status} ${Version}' "$1"
}

confirm() {
    printf '%s [y/N] ' "$1"
    if read -r answer; then
        case "$answer" in
            y|Y|yes) echo PASS; return ;;
        esac
    fi
    echo FAIL
    failed=1
}

failed=0
printf 'Desktop check %s on %s at %s\n' "$1" "$(hostname)" "$(date -u +%FT%TZ)"
base=$(installed snitch)
echo "snitch $base"
case "$base" in 'installed '*) ;; *) exit 1 ;; esac
desktop=$(installed "$package")
echo "$package $desktop"
[ "$base" = "$desktop" ] || { echo 'Package versions or installation states differ.'; exit 1; }
/usr/bin/snitch -version
/usr/bin/snitch status
if [ "$1" = plasma ]; then
    confirm 'Did the tray appear automatically at login and show its menu?'
    confirm 'Did snitch ask show the connection and accept the intended answer?'
else
    command -v hyprctl >/dev/null || { echo 'Missing hyprctl'; exit 1; }
    hyprctl version
    test -r "/usr/share/snitch/hyprland/snitch.${1#hyprland-}"
    test -r /usr/share/snitch/hyprland/waybar-snitch.jsonc
    confirm 'After login with the include enabled, did a watcher open a question automatically?'
    confirm 'Does Super+N open a centred floating question and Super+Shift+N the overview?'
    confirm 'Does the bar show the daemon state and, with the tray enabled, its icon and menu?'
    confirm 'With tray and notification server absent, do terminal questions and bar status still work?'
fi
exit "$failed"
