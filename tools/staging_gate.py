"""Fail closed on self-approval, missing approvals, rejected reviews, or stale sequences."""
import json
import re
import sys

ENV = "svalinn-staging"
PREFIX = "refs/tags/svalinn-staging-"

def reviewed(rows, actor):
    if not isinstance(rows,list) or not actor:
        return False
    found=False
    for r in rows:
        if any(e.get("name")==ENV for e in r["environments"]):
            if r["state"] != "approved":
                return False
            u=r["user"]
            found |= u.get("type")=="User" and bool(u.get("login")) and u["login"].casefold()!=actor.casefold()
    return found


def newer(rows, sequence):
    if not isinstance(rows,list) or not 0<sequence<2**63:
        return False
    for r in rows:
        ref=r["ref"]
        if not ref.startswith(PREFIX):
            return False
        n=ref[len(PREFIX):]
        if not re.fullmatch(r"[1-9][0-9]{0,18}",n) or int(n)>=sequence:
            return False
    return True


if __name__=="__main__":
    mode,value=sys.argv[1:]
    data=json.load(sys.stdin)
    ok=reviewed(data,value) if mode=="reviews" else mode=="sequence" and newer(data,int(value))
    if not ok:
        sys.exit("staging gate rejected: "+mode)
