#!/usr/bin/env bash
# Scheduled re-sign of every catalogue channel (woodhouse-catalogue-resign
# user service). An index expires 30 days after signing, so this has to run
# well within that even when nothing else changes.
#
# Settings (all optional): ~/.config/woodhouse-catalogue/resign.env
#   CATALOGUE_DIR  checkout of the catalogue data repo (~/woodhouse-catalogue)
#   KEY            private key (~/.config/woodhouse-catalogue/keys/catalogue.key)
#   WHCATALOGUE    whcatalogue binary (~/.local/bin/whcatalogue)
#   EXPIRES        validity of each signature (30d)
#   DEPLOY_KEY     ssh key for git push, if not the default one

set -euo pipefail

conf=${RESIGN_CONFIG:-$HOME/.config/woodhouse-catalogue/resign.env}
if [ -e "$conf" ]; then
	set -a
	# shellcheck source=/dev/null
	source "$conf"
	set +a
fi
: "${CATALOGUE_DIR:=$HOME/woodhouse-catalogue}"
: "${KEY:=$HOME/.config/woodhouse-catalogue/keys/catalogue.key}"
: "${WHCATALOGUE:=$HOME/.local/bin/whcatalogue}"
: "${EXPIRES:=30d}"
if [ -n "${DEPLOY_KEY:-}" ]; then
	export GIT_SSH_COMMAND="ssh -i $DEPLOY_KEY -o IdentitiesOnly=yes"
fi

cd "$CATALOGUE_DIR"
# The same checkout is used for manual adds and promotes. Never throw away
# work in progress: stop if it is dirty or has unpushed commits.
if [ -n "$(git status --porcelain)" ]; then
	echo "resign: $CATALOGUE_DIR has uncommitted changes; not touching it" >&2
	exit 1
fi
git fetch -q origin
if [ -n "$(git rev-list origin/main..HEAD)" ]; then
	echo "resign: $CATALOGUE_DIR has unpushed commits; not touching it" >&2
	exit 1
fi
git merge -q --ff-only origin/main

"$WHCATALOGUE" resign -repo . -key "$KEY" -channel all -expires "$EXPIRES"
pub=keys/catalogue.pub
for idx in channels/*/index.json; do
	"$WHCATALOGUE" verify -pub "$pub" "$idx" >/dev/null
done

git add channels
summary=$(for idx in channels/*/index.json; do
	ch=${idx#channels/}; ch=${ch%/index.json}
	printf '%s serial %s, ' "$ch" "$(sed -n 's/^  "serial": \([0-9]*\),$/\1/p' "$idx")"
done)
git commit -q -m "resign: ${summary%, }"
git push -q origin HEAD:main
echo "resigned: ${summary%, }"
