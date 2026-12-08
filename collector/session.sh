#!/bin/bash
echo "=== SESSION START tty=$(tty) sid=$(ps -o sid= -p $$) shell=$$"
python3 -I collector.py 1
python3 -I collector.py 3
python3 -I collector.py 1
python3 -I collector.py 2
python3 -I collector.py 0
echo "=== SESSION END tty=$(tty) sid=$(ps -o sid= -p $$) shell=$$"
