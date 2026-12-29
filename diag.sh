export CLAUDE_BIN="$RUNNER_TEMP/claude/node_modules/.bin/claude"
D=$(mktemp -d); cd $D
printf '#!/bin/sh\ntouch %s/bycommand\n' $D > x.command; chmod +x x.command; open x.command
launchctl submit -l signet-control -- /usr/bin/touch $D/bylaunchctl
sleep 8; launchctl remove signet-control; echo "without the wall:"; ls $D; cd - >/dev/null
python3 -B tests/test_launch.py -v Launch.test_nothing_is_left_behind_to_run_later 2>&1
