#!/usr/bin/env bash
set -euo pipefail
# GH_TOKEN is supplied only to this final step, never SDK compilation steps.
python3 - <<'PY'
import json,hashlib,pathlib,os
p=json.load(open('review/sdk-compile-pins.json'))
assert p['releasePublicationIndependentlyApproved'] is True
assert p['repositoryReleaseSafeguardsIndependentlyVerified'] is True
assert p['independentlyClearedPlatforms'][os.environ['PLATFORM']] is True
assert os.environ['GITHUB_REPOSITORY']==p['repository']
archive=pathlib.Path('sdk-'+os.environ['PLATFORM']+'-'+os.environ['GITHUB_RUN_ID']+'.tar.gz')
expected,name=pathlib.Path('SDK-ARCHIVE-SHA256.txt').read_text().strip().split(None,1)
assert name.strip()==archive.name
assert hashlib.sha256(archive.read_bytes()).hexdigest()==expected
PY
tag="sdk-${PLATFORM}-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
archive="sdk-${PLATFORM}-${GITHUB_RUN_ID}.tar.gz"
# Create the unique lightweight tag explicitly; never move or reuse an existing tag.
gh api --method POST "repos/$GITHUB_REPOSITORY/git/refs" -f "ref=refs/tags/$tag" -f "sha=$GITHUB_SHA" > release-tag-created.json
# Upload while draft, verify server digests, then publish immutable assets.
gh release create "$tag" "$archive" SDK-ARCHIVE-SHA256.txt --repo "$GITHUB_REPOSITORY" --target "$GITHUB_SHA" --verify-tag --draft --prerelease --title "Public ${PLATFORM} SDK verification payload" --notes 'Public upstream SDK binaries, compatible generated bindings, license texts, SHA-256 manifests, declared dependency inventory and unsigned source build provenance. No application binary, signing or physical device acceptance. Independent artifact verification required before integration.'
gh api "repos/$GITHUB_REPOSITORY/releases/tags/$tag" > release-draft.json
python3 review/scripts/verify-release.py release-draft.json draft "$tag"
gh api "repos/$GITHUB_REPOSITORY/git/ref/tags/$tag" > release-tag.json
python3 - <<'PY'
import json,os
p=json.load(open('release-tag.json'))
assert p['object']['type']=='commit' and p['object']['sha']==os.environ['GITHUB_SHA'], 'SDK tag does not identify the reviewed workflow commit'
PY
gh release edit "$tag" --repo "$GITHUB_REPOSITORY" --draft=false
gh api "repos/$GITHUB_REPOSITORY/releases/tags/$tag" > release-published.json
python3 review/scripts/verify-release.py release-published.json published "$tag"
cat SDK-ARCHIVE-SHA256.txt release-published.json release-tag.json
