#!/usr/bin/env bash
# ufs_cmd.sh "<コマンド>" [待ち秒]  -- 常駐の ufs(ufs_start.sh)へ 1 行送り、その間に出た行を表示する。
# プロセスが居なければ書き込まない(FIFO でブロックしないため)。
LOG=/tmp/ufs.log
WAIT=${2:-3}
if ! pgrep -x ufs > /dev/null; then echo "!! ufs が動いていない(ufs_start.sh を先に)"; exit 1; fi
BEFORE=$(wc -l < "$LOG")
timeout 5 bash -c "echo '$1' > /tmp/ufs_in" || { echo "!! FIFO への書き込みがタイムアウト"; exit 1; }
sleep "$WAIT"
tail -n +$((BEFORE + 1)) "$LOG"
pgrep -x ufs > /dev/null || echo "!! 実行の後にプロセスが消えた(落ちた疑い)"
