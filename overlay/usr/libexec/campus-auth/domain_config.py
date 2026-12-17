#!/usr/bin/python3
# CRUD for hand-maintained domain rules used by multidial's game/latency
# classifier.  Operates ONLY on *.user.txt (auto-subscribed lists are never
# touched) plus domain_labels.txt (domain<TAB>human label for the UI).
# Invoked by the LuCI controller campus_auth_domain_config endpoint.
import os
import sys
import json
import tempfile

DIR = "/etc/campus-auth"
FILES = {
    "game":     "game_domains.user.txt",
    "platform": "platform_domains.user.txt",
    "lat":      "lat_domains.user.txt",
    "labels":   "domain_labels.txt",
}


def arg(name, default=""):
    if name in sys.argv:
        i = sys.argv.index(name)
        if i + 1 < len(sys.argv):
            return sys.argv[i + 1]
    return default


def read_entries(listname):
    path = os.path.join(DIR, FILES[listname])
    entries = []
    try:
        with open(path, "r", errors="replace") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                if "\t" in s:
                    dom, label = s.split("\t", 1)
                    entries.append({"domain": dom.strip(),
                                    "label": label.strip()})
                else:
                    entries.append({"domain": s, "label": ""})
    except Exception:
        pass
    return entries


def write_entries(listname, entries):
    path = os.path.join(DIR, FILES[listname])
    lines = ["# 手工维护，自动订阅更新不会覆盖本文件\n"]
    for e in entries:
        dom = e["domain"]
        label = e.get("label", "")
        lines.append((dom + "\t" + label if label else dom) + "\n")
    fd, tmp = tempfile.mkstemp(dir=DIR, prefix=".domcfg.")
    try:
        with os.fdopen(fd, "w", errors="replace") as f:
            f.writelines(lines)
        os.replace(tmp, path)
        os.chmod(path, 0o644)
    except Exception as ex:
        try:
            os.unlink(tmp)
        except Exception:
            pass
        raise ex


def valid_domain(d):
    if not d or len(d) > 253:
        return False
    if ".." in d or d.startswith(".") or d.endswith("."):
        return False
    for ch in d:
        if not (ch.isalnum() or ch in ".-_"):
            return False
    return "." in d


def main():
    act = arg("--act", "list")
    listname = arg("--list", "game")
    if listname not in FILES:
        print(json.dumps({"ok": False, "error": "bad list"}))
        return
    entries = read_entries(listname)
    if act == "list":
        print(json.dumps({"ok": True, "list": listname, "entries": entries},
                         ensure_ascii=False))
        return
    raw = arg("--domain", "")
    # labels may be "domain|Label (游戏名)"; split for all list types so a
    # user can annotate any domain.
    label = ""
    dom = raw
    if "|" in raw:
        dom, label = raw.split("|", 1)
    dom = dom.strip().lower()
    if not valid_domain(dom):
        print(json.dumps({"ok": False, "error": "invalid domain"}))
        return
    if act == "add":
        if any(e["domain"] == dom for e in entries):
            print(json.dumps({"ok": False, "error": "exists"}))
            return
        entries.append({"domain": dom, "label": label.strip()})
        write_entries(listname, entries)
        print(json.dumps({"ok": True, "added": dom, "count": len(entries)},
                         ensure_ascii=False))
    elif act == "del":
        before = len(entries)
        entries = [e for e in entries if e["domain"] != dom]
        if len(entries) == before:
            print(json.dumps({"ok": False, "error": "not found"}))
            return
        write_entries(listname, entries)
        print(json.dumps({"ok": True, "removed": dom, "count": len(entries)},
                         ensure_ascii=False))
    elif act == "label":
        found = False
        for e in entries:
            if e["domain"] == dom:
                e["label"] = label.strip()
                found = True
                break
        if not found:
            print(json.dumps({"ok": False, "error": "not found"}))
            return
        write_entries(listname, entries)
        print(json.dumps({"ok": True, "labeled": dom, "label": label.strip()},
                         ensure_ascii=False))
    else:
        print(json.dumps({"ok": False, "error": "bad act"}))


if __name__ == "__main__":
    main()
