#!/usr/bin/env bash
# Release coordinator pre-tag check (admin-read gh auth is required).
# This only reads GitHub state; it does not tag, publish, or change settings.
set -euo pipefail
repo=GoCodeAlone/workflow-plugin-product-capture
if [[ $# != 2 || ! "$1" =~ ^[0-9a-f]{40}$ || ! "$2" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  echo 'Require exact signed main commit SHA and unused stable release tag' >&2
  exit 1
fi
sha="$1"
tag="$2"
if ! policy="$(gh api --method GET -H 'X-GitHub-Api-Version: 2026-03-10' "repos/$repo/immutable-releases" 2>/dev/null)" || ! jq -es 'length == 1 and .[0].enabled == true' <<< "$policy" >/dev/null 2>&1; then
  echo 'Release immutability is disabled or cannot be verified with admin-read access; do not create the tag' >&2
  exit 1
fi
if ! main="$(gh api --method GET "repos/$repo/commits/main" 2>/dev/null)" || ! jq -es --arg sha "$sha" 'length == 1 and (.[0] | .sha == $sha and .commit.verification.verified == true)' <<< "$main" >/dev/null 2>&1; then
  echo 'Exact signed current main could not be verified; do not create the tag' >&2
  exit 1
fi
if ! refs="$(gh api --method GET "repos/$repo/git/matching-refs/tags/$tag" 2>/dev/null)" || ! jq -es 'length == 1 and (.[0] | type == "array" and length == 0)' <<< "$refs" >/dev/null 2>&1; then
  echo 'Tag is already present or absence cannot be verified; do not create the tag' >&2
  exit 1
fi
if ! releases="$(gh api --method GET --paginate --slurp "repos/$repo/releases?per_page=100" 2>/dev/null)" || ! jq -es --arg tag "$tag" 'length == 1 and (.[0] | type == "array" and all(.[]; type == "array") and all(.[][]; (.tag_name | type == "string") and .tag_name != $tag))' <<< "$releases" >/dev/null 2>&1; then
  echo 'Release is already present or absence cannot be verified; do not create the tag' >&2
  exit 1
fi
printf 'Verified immutable release policy, signed main %s and unused tag %s\n' "$sha" "$tag"
