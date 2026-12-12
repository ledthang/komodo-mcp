#!/bin/sh
set -eu
git config core.hooksPath .githooks
printf '%s\n' 'Go formatting hook installed.'
