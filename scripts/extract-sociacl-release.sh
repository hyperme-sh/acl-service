#!/usr/bin/env bash
set -euo pipefail

metadata=$1
destination=$2
version=$(cat "$metadata/sociacl-native.version")
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
read -r digest _ < "$metadata/sociacl-native.sha256"
[[ $digest =~ ^[0-9a-f]{64}$ ]]

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
git init --quiet "$scratch"
git -C "$scratch" fetch --quiet --depth=1 https://github.com/FyberLabs/SociACL.git "refs/tags/sociacl-v$version"
git -C "$scratch" -c tar.umask=0002 archive --format=tar FETCH_HEAD > "$scratch/sociacl-native.tar"
(cd "$scratch" && printf '%s  sociacl-native.tar\n' "$digest" | sha256sum --check --strict)

mkdir -p -- "$destination"
[[ -z $(find "$destination" -mindepth 1 -maxdepth 1 -print -quit) ]]
tar -xf "$scratch/sociacl-native.tar" -C "$destination"
