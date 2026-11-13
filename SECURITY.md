# Security

drums-criu is upstream CRIU plus the Drums patches listed in [README.md](README.md). Which process to use depends on
where the problem is.

## A problem in CRIU itself

Report it to upstream, not here: the maintainers in upstream's [MAINTAINERS](MAINTAINERS) file, the CRIU development
mailing list (`criu AT lists.linux.dev`, archive at <https://lore.kernel.org/criu>) or a private report through
<https://github.com/checkpoint-restore/criu/security>. This fork follows upstream releases and picks up their fixes.

## A problem in the Drums patches

Use GitHub's private vulnerability reporting on this repository:
<https://github.com/Drums-Labs/drums-criu/security/advisories/new>. Do not open a public issue for a security problem.
You will get an acknowledgement within 3 business days and a fix or a plan within 30 days. Please include the commit
you built, the command line, the CRIU log at `-v4` and, if you can, a zdtm or `test/others` reproduction.

## Supported versions

Only the `drums-main` branch. There are no maintained release branches; drumsd pins a commit of `drums-main` in its
`install/lock.json`.

## Scope and known limitations

- CRIU runs as root, and this fork does not change that. The desktop processes it restores for Drums run as an
  unprivileged user inside their own namespaces with `no_new_privs` set on the environment's init, so setuid bits
  and file capabilities give nothing; that is drumsd's doing and does not depend on this fork.
- `--userns-remap` gives each restored copy of a checkpoint its own range of host ids. The default drumsd profile
  uses it; restored siblings that share the origin's uid range are accepted only inside one trusted customer's
  boundary, not as isolation between hostile tenants.
- A template server holds a checkpoint's memory and forks every restore of that checkpoint from it. Anything that
  can connect to its UNIX socket can ask for a restore, so the socket's directory must not be reachable by
  untrusted users; drumsd creates it under its own state directory. A request is refused unless every image file in
  its `-D` directory is the inode the template was built from, unchanged.
