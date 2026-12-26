#!/usr/bin/env bash
# Before validators built from VR C14 WP3 (verify-only) are restarted: each one would refuse to start if MIGRATE_ON_START
# reads as anything but a "false" spelling, the same rule as pkg/envvar.Bool (true/1/t/yes/y/on in any case are switches
# that are now refused; any other text is refused by the reader). The value is read from inside a container of each service,
# so every place it can be set counts: env_file entries (.env.shared, secrets/validator-N.env), environment: blocks, and
# compose interpolation. Prints service names and verdicts only.
#
#   deploy/schema-owner-preflight.sh validator-1 validator-2 ...     (run in the compose project directory)
set -euo pipefail

# migrate_on_start_verdict VALUE -> "ok" when a verify-only validator starts with it, "refused" otherwise.
migrate_on_start_verdict() {
    local v
    v=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
    case "$v" in
        "" | 0 | f | false | no | n | off) echo ok ;;
        *) echo refused ;;
    esac
}

if [ "${SCHEMA_PREFLIGHT_LIB:-}" = 1 ]; then
    return 0 2>/dev/null || exit 0
fi

[ "$#" -gt 0 ] || { echo "usage: $0 <service>..." >&2; exit 2; }
bad=0
for svc in "$@"; do
    value=$(docker compose run --rm --no-deps -T --entrypoint /bin/sh "$svc" -c 'printenv MIGRATE_ON_START || true' 2>/dev/null) \
        || { echo "  $svc: could not read its environment"; bad=1; continue; }
    verdict=$(migrate_on_start_verdict "$value")
    echo "  $svc: MIGRATE_ON_START $verdict"
    [ "$verdict" = ok ] || bad=1
done
exit "$bad"
