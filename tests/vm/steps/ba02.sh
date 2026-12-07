# tag: tony
# harness: none
# signin: no
# qwen: no
# timeout: 900
# needs: acct-A4
# source: acctA4_research.md, box run BA-2: derm init, yes (one derm question, then sudo's own password prompt)
. "$(dirname "$0")/../lib.sh"
need_a4
needs "not written for the VM: run on the box as acctA4_research.md BA-2 says. derm init asks one question and sudo asks Tony's password; the VM's suite account comes from install.sh instead"
