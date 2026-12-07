# tag: auto
# harness: none
# signin: no
# qwen: no
# timeout: 300
# needs: acct-A4
# source: acctA4_research.md, box run BA-3: a project in the home
. "$(dirname "$0")/../lib.sh"
need_a4
h=/home/$PERSON
uid="$(id -u "$ACCOUNT_USER")"
as_person mkdir -p "$h/a4proj" && as_person sh -c "echo hi > $h/a4proj/README"
as_person "$DERM" project add "$h/a4proj" || fail "project add"
getfacl -p "$h" "$h/a4proj" "$h/a4proj/README" | tee "$OUT/ba03.acl"
acl="$(getfacl -n -p "$h")" && grep -q "^user:$uid:--x" <<<"$acl" || fail "no --x for the account on ~"
acl="$(getfacl -n -p "$h/a4proj")" && grep -q "^user:$uid:" <<<"$acl" || fail "no entry for the account on the project"
python3 -I -c 'import json,sys;p=[x for x in json.load(open(sys.argv[1]))["projects"] if x["folder"]==sys.argv[2]];sys.exit(0 if p and p[0].get("acl") else 1)' \
	"$h/.derm/projects.json" "$h/a4proj" || fail "the record holds no acl"
pass
