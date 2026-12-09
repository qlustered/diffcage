# Security policy

diffcage is a security tool, so some bugs in it are vulnerabilities in the projects that rely
on it. Please report these privately:

- a way for code in a PR to escape the sandbox, reach the network, or read or change anything
  outside it
- a way to do something the analyzer should report (read credentials, exfiltrate, persist)
  without it being reported, or to make diffcage report a clean run when it wasn't
- a way for PR content (file names, diffs, commit messages, the description, test output) to
  inject terminal escapes, run commands, or steer `diffcage merge` or `diffcage review` past
  their lockdown
- a way for a PR to change diffcage's settings, the lockfile or the pytest config that are used

Use GitHub's private vulnerability reporting: **Security → Report a vulnerability** on
<https://github.com/qlustered/diffcage>. Please include the diffcage commit, your OS and kernel,
and a minimal PR or directory that reproduces it.

Known limits are not vulnerabilities: a payload that stays quiet in the sandbox (time bombs,
sandbox or CI detection, untested branches), kernel exploits (bwrap shares the host kernel), and
prompt injection that only changes what an AI review says. See the limits in
[docs/how-it-works.md](docs/how-it-works.md#limits). Better detection for these is still
welcome as a regular issue.

Only the latest commit on `master` is supported for now.
