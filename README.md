# drums-criu

[![CI](https://github.com/Drums-Labs/drums-criu/actions/workflows/ci.yml/badge.svg?branch=drums-main)](https://github.com/Drums-Labs/drums-criu/actions/workflows/ci.yml)

This is the [Drums](https://drums.run) fork of [CRIU](https://github.com/checkpoint-restore/criu). It is
upstream CRIU v4.3 plus the patches [drumsd](https://github.com/Drums-Labs/drumsd) needs to restore, fork and reset
full Linux desktops from one checkpoint. It isn't a general-purpose CRIU release. For CRIU itself, use
[criu.org](https://criu.org) and the upstream repository. Report problems with the Drums patches here.

Drums' part of this README ends at the horizontal rule. Everything after it is upstream's README, unchanged.

## What the patches add

- **A memory template server** (`criu restore --template-server SOCK`). One process reads a checkpoint once and forks
  a child per restore, so sibling desktops share their memory copy-on-write instead of each reading the images.
- **Nested namespaces** (`--nested-pidns`). Dump and restore trees with their own pid, user, net, uts, ipc and mount
  namespaces below the root task, which is what Chrome's sandbox creates.
- **`--userns-remap`**, which gives each restored copy its own range of host uids and gids.
- **Incremental dumps of a restored tree**, so saving a reached state writes only what changed.
- **Fidelity fixes** for state a full desktop carries: POSIX locks, memory protection keys, `RLIMIT_FSIZE`,
  interrupted syscalls, overlay fsnotify marks, and several restore hangs.

`git log --no-merges v4.3..drums-main` is the full difference. Each patch series, why drumsd needs it, the full
commit list, and how drumsd invokes the binary are in [docs/drums-fork.md](docs/drums-fork.md).

## Build

Same as upstream. On Ubuntu 24.04:

```bash
sudo apt-get install -y build-essential pkg-config git libprotobuf-dev libprotobuf-c-dev \
  protobuf-c-compiler protobuf-compiler python3-protobuf libnl-3-dev libnet1-dev libcap-dev \
  libbsd-dev libgnutls28-dev libnftables-dev libaio-dev libdrm-dev uuid-dev libnl-route-3-dev

git clone https://github.com/Drums-Labs/drums-criu.git
cd drums-criu
make -j"$(nproc)" criu
sudo ./criu/criu check
```

For other distributions and `make install`, see [INSTALL.md](INSTALL.md). Builds aren't byte-reproducible, so
drumsd pins the source commit rather than a binary hash.

## Test

```bash
make -j"$(nproc)" -C test/zdtm
sudo ./test/zdtm.py run -t zdtm/static/userns_nested01 -t zdtm/static/userns_remap01 -t zdtm/static/pkey01
```

The list of zdtm tests the Drums patches add, and what CI runs, is in [docs/drums-fork.md](docs/drums-fork.md#tests).

## Security and license

Report problems in the Drums patches through this repository's private vulnerability reporting
([SECURITY.md](SECURITY.md)). Problems in CRIU itself go to upstream.

The license is unchanged from upstream: GPL-2.0 ([COPYING](COPYING)), LGPL-2.1 for `lib/`, and Expat (MIT) for
`images/`.

---

<p align="center"><img src="Documentation/logo.svg" width="256px"/></p>

## CRIU -- A project to implement checkpoint/restore functionality for Linux

CRIU (stands for Checkpoint and Restore in Userspace) is a utility to checkpoint/restore Linux tasks.

Using this tool, you can freeze a running application (or part of it) and checkpoint
it to a hard drive as a collection of files. You can then use the files to restore and run the
application from the point it was frozen at. The distinctive feature of the CRIU
project is that it is mainly implemented in user space. There are some more projects
doing C/R for Linux, and so far CRIU [appears to be](https://criu.org/Comparison_to_other_CR_projects)
the most feature-rich and up-to-date with the kernel.

CRIU project is (almost) the never-ending story, because we have to always keep up with the
Linux kernel supporting checkpoint and restore for all the features it provides. Thus we're
looking for contributors of all kinds -- feedback, bug reports, testing, coding, writing, etc.
Please refer to [CONTRIBUTING.md](CONTRIBUTING.md) if you would like to get involved.

The project [started](https://criu.org/History) as the way to do live migration for OpenVZ
Linux containers, but later grew to more sophisticated and flexible tool. It is currently
used by (integrated into) OpenVZ, LXC/LXD, Docker, and other software, project gets tremendous
help from the community, and its packages are included into many Linux distributions.

The project home is at http://criu.org. This wiki contains all the knowledge base for CRIU we have.
Pages worth starting with are:
- [Installation instructions](http://criu.org/Installation)
- [A simple example of usage](http://criu.org/Simple_loop)
- [Examples of more advanced usage](https://criu.org/Category:HOWTO)
- Troubleshooting can be hard, some help can be found [here](https://criu.org/When_C/R_fails), [here](https://criu.org/What_cannot_be_checkpointed) and [here](https://criu.org/index.php?title=FAQ)

### Checkpoint and restore of simple loop process
<p align="center"><a href="https://asciinema.org/a/232445"><img src="https://asciinema.org/a/232445.png" width="572px" height="412px"/></a></p>

## Advanced features

As main usage for CRIU is live migration, there's a library for it called P.Haul. Also the
project exposes two cool core features as standalone libraries. These are libcompel for parasite code
injection and libsoccr for TCP connections checkpoint-restore.

### Live migration

True [live migration](https://criu.org/Live_migration) using CRIU is possible, but doing
all the steps by hands might be complicated. The [phaul sub-project](https://criu.org/P.Haul)
provides a Go library that encapsulates most of the complexity. This library and the Go bindings
for CRIU are stored in the [go-criu](https://github.com/checkpoint-restore/go-criu) repository.


### Parasite code injection

In order to get state of the running process CRIU needs to make this process execute
some code, that would fetch the required information. To make this happen without
killing the application itself, CRIU uses the [parasite code injection](https://criu.org/Parasite_code)
technique, which is also available as a standalone library called [libcompel](https://criu.org/Compel).

### TCP sockets checkpoint-restore

One of the CRIU features is the ability to save and restore state of a TCP socket
without breaking the connection. This functionality is considered to be useful by
itself, and we have it available as the [libsoccr library](https://criu.org/Libsoccr).

## Licence

The project is licensed under GPLv2 (though files sitting in the lib/ directory are LGPLv2.1).

All files in the images/ directory are licensed under the Expat license (so-called MIT).
See the images/LICENSE file.
