#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git init -b main
fi

if git remote get-url origin >/dev/null 2>&1; then
    git remote set-url origin git@github.com:HuJK/BoringSuccessVPN.git
else
    git remote add origin git@github.com:HuJK/BoringSuccessVPN.git
fi

printf '\nGit repository and remote configured:\n'
git status --short --branch
git remote -v
printf '\nNo commit or push was performed.\n'
