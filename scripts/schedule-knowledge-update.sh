#!/usr/bin/env sh
# Print the cron line to install; this script does not modify crontab itself.
# Usage: scripts/schedule-knowledge-update.sh /path/to/ai-look
set -eu
REPO_ROOT="${1:-$(pwd)}"
printf '30 3 * * * cd %s && .venv/bin/python main.py knowledge-update --limit 200 >> data/knowledge-updates/update.log 2>&1\n' "$REPO_ROOT"
