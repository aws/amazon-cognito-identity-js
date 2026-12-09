#!/bin/bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
dest=$(mktemp -d)
npm pack --pack-destination "$dest" --silent > /dev/null
tarball=$(ls "$dest"/amazon-cognito-identity-js-*.tgz)

for app in browser server; do
  npm ci --prefix "apps/$app" --no-audit --no-fund
  npm install --prefix "apps/$app" --no-save --no-audit --no-fund "$tarball"
  test -f "apps/$app/node_modules/amazon-cognito-identity-js/dist/index.js"
done
