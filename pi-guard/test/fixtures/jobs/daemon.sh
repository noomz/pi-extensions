#!/bin/sh
# A double-forked daemon: the subshell exits, its child starts a new session (macOS has no setsid(1); perl's POSIX::setsid
# does the same) and sleeps with ppid 1.
( perl -MPOSIX -e 'POSIX::setsid(); exec "/bin/sleep", "60"' & ) ; exit 0
