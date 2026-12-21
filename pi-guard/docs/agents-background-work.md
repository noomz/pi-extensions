## Background work and scheduling

- The session's boundary (in the system prompt) says whether jobs are on. With jobs on, a command ending in `&` (`X &`, `nohup X &`) runs in the sandbox as a job: it keeps running after the call, `/guard jobs` lists it, and it stops when the session ends. `setsid X` and `daemonize X` stay refused: use `X &` or `nohup X &`. Redirect its output to a file (`cmd > /tmp/cmd.log 2>&1 &`) and read the file.
- With jobs off (Linux, `/guard off`, no sandbox), pi-guard refuses any command that leaves a process running. Run it in the foreground with a fitting timeout, or give the operator the exact command to run in their own terminal. Say plainly that pi-guard cannot keep it running here.
- A job cannot be scheduled for later: `crontab`, `at`, `launchctl`, `systemctl start`, `tmux` and `screen` stay refused. For recurring, deferred or "remind me" work, tell the operator.
- A program that cannot run in the sandbox (for example `tart run`) asks the operator on a card each time, when the boundary lists door jobs; otherwise give the operator the command.
- When a result ends with `pi-guard sandbox blocked: …`, run the same command again, or just the part that failed, once. Don't work around the wall another way.
- Never wait with `sleep N` or a polling loop on a job; read its log file when you need its state.
- `job_run`, `job_*`, `schedule_prompt` and other extension tools are refused until the operator admits them with `/guard admit`: don't call them.
