export CLAUDE_BIN="$RUNNER_TEMP/claude/node_modules/.bin/claude"
file -L $CLAUDE_BIN; time $CLAUDE_BIN --version
cat > /tmp/one.py <<'P'
import sys,time,os,subprocess
sys.path.insert(0,'tests'); import test_launch as t
def show(name,**k):
    a=time.time(); c=t.Case(**k); print(name,'setup',time.time()-a)
    cfg=c.scratch.write('launch.json',c.config); e=dict(c.env)
    a=time.time()
    p=subprocess.Popen([t.SIGNET,'launch','--config',cfg,'--','-p','go','--debug-file',c.work+'/dbg','--model','claude-sonnet-4-5','--allowedTools','Bash'],cwd=c.work,env=e,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    try: out=p.communicate(timeout=20)[0]
    except subprocess.TimeoutExpired:
        os.system('ps -axo pid,ppid,stat,command | grep -i "claude\\|signet" | cut -c1-200 | grep -v grep; sample $(pgrep -n claude) 1 2>/dev/null | head -60')
        p.kill(); os.system('pkill -9 claude'); out=b'TIMEOUT '+(p.stdout.read())
    print(name,'took',time.time()-a,'code',p.returncode,'ran',c.ran,'asked',c.model.asked,'req',len(c.model.requests)); print(out.decode()[-1500:])
    if os.path.exists(c.work+'/dbg'): print(open(c.work+'/dbg').read()[-5000:])
show('yes'); show('no',verdict=t.NO)
P
date; python3 -B /tmp/one.py 2>&1
log show --last 2m --style compact --predicate 'eventMessage CONTAINS "deny("' 2>/dev/null | grep -o "Sandbox.*" | sed 's/([0-9]*)//' | sort | uniq -c | sort -rn | head -60
