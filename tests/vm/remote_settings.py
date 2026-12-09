"""One line on a file: is it there, and is it exactly an empty object? Its
content is never printed. lib.sh runs this as the account."""

import json
import os
import stat
import sys

try:
    s = os.lstat(sys.argv[1])
except OSError as e:
    print(f"there: no ({e.strerror})")
    sys.exit()
try:
    with open(os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), encoding="utf-8") as f:
        empty = stat.S_ISREG(s.st_mode) and json.loads(f.read(65536)) == {}
except (OSError, ValueError):
    empty = False
kind = f"there: yes, mode {stat.filemode(s.st_mode)}, uid {s.st_uid}, {s.st_size} bytes"
print(f"{kind}; exactly an empty object: {'yes' if empty else 'no'}")
