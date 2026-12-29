export CLAUDE_BIN="$RUNNER_TEMP/claude/node_modules/.bin/claude"
date; python3 -B tests/test_launch.py -v 2>&1; date
