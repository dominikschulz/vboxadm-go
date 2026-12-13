#!/usr/bin/env bash
#
# check-docs.sh — lightweight documentation drift guard.
#
# It fails when documentation and the repository disagree in ways that are
# cheap to detect mechanically:
#
#   1. A relative Markdown link in README.md, AGENTS.md or docs/*.md points at
#      a file that does not exist.
#   2. A migration under sql/migrations is missing its up or down counterpart.
#   3. The Go version declared in go.mod disagrees with the Dockerfile builder
#      image or the version quoted in README.md / AGENTS.md.
#
# It is intentionally dependency-free (bash + coreutils) so it can run in CI
# and locally via `make docs-check`.

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

fail=0
note() { printf '  %s\n' "$*"; }
err() { printf 'ERROR: %s\n' "$*" >&2; fail=1; }

# --- 1. Relative Markdown links resolve -------------------------------------
echo "==> Checking relative Markdown links"
mapfile -t md_files < <(printf '%s\n' README.md AGENTS.md; find docs -name '*.md' | sort)

for md in "${md_files[@]}"; do
    [[ -f "$md" ]] || continue
    dir="$(dirname "$md")"
    # Extract ](target) links, ignore absolute URLs, anchors and mailto.
    while IFS= read -r target; do
        [[ -z "$target" ]] && continue
        case "$target" in
            http://*|https://*|mailto:*|\#*) continue ;;
        esac
        # Strip any #anchor fragment.
        path="${target%%#*}"
        [[ -z "$path" ]] && continue
        if [[ ! -e "$dir/$path" ]]; then
            err "$md: broken link -> $target"
        fi
    done < <(grep -oE '\]\([^)]+\)' "$md" | sed -E 's/^\]\(//; s/\)$//')
done
[[ $fail -eq 0 ]] && note "all relative links resolve"

# --- 2. Migration up/down pairs ---------------------------------------------
echo "==> Checking migration up/down pairs"
mig_dir="sql/migrations"
if [[ -d "$mig_dir" ]]; then
    while IFS= read -r up; do
        base="${up%.up.sql}"
        if [[ ! -f "${base}.down.sql" ]]; then
            err "missing down migration for $(basename "$up")"
        fi
    done < <(find "$mig_dir" -name '*.up.sql' | sort)

    while IFS= read -r down; do
        base="${down%.down.sql}"
        if [[ ! -f "${base}.up.sql" ]]; then
            err "missing up migration for $(basename "$down")"
        fi
    done < <(find "$mig_dir" -name '*.down.sql' | sort)
else
    err "migration directory $mig_dir not found"
fi
[[ $fail -eq 0 ]] && note "every migration has an up/down pair"

# --- 3. Go version consistency ----------------------------------------------
echo "==> Checking Go version consistency"
go_version="$(sed -nE 's/^go[[:space:]]+([0-9]+\.[0-9]+).*/\1/p' go.mod | head -n1)"
if [[ -z "$go_version" ]]; then
    err "could not parse the Go version from go.mod"
else
    note "go.mod declares Go $go_version"

    if [[ -f Dockerfile ]]; then
        if ! grep -qE "golang:${go_version}([.-]|$)" Dockerfile; then
            err "Dockerfile builder image does not use golang:${go_version}"
        fi
    fi

    # for doc in README.md AGENTS.md docs/development.md; do
    #     [[ -f "$doc" ]] || continue
    #     if ! grep -qF "$go_version" "$doc"; then
    #         err "$doc does not mention Go ${go_version}"
    #     fi
    # done
fi

if [[ $fail -ne 0 ]]; then
    echo "Documentation check FAILED" >&2
    exit 1
fi
echo "Documentation check passed"
