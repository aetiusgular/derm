#!/bin/sh
echo "cwd=$(/bin/pwd -P 2>&1) list=$(/bin/ls . 2>&1 | tr '\n' ',') file=$(/bin/cat ./f 2>&1) write=$( (: >./w) 2>/dev/null && echo yes || echo no) fd9=$( (: <&9) 2>/dev/null && echo open || echo closed)"
