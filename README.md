# Run any VM anywhere 

[![Test](https://github.com/anyvm-org/anyvm/actions/workflows/test.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/test.yml)

**Website: [anyvm.org](https://anyvm.org)** -- the guest/architecture matrix,
per-guest notes, the full CLI reference and troubleshooting, in English and
Chinese.

anyvm is a single-file tool for bootstrapping BSD, Illumos, Linux, Haiku, GNU Hurd, Plan 9, ReactOS, LiberNT, RISC OS and Redox OS guests with QEMU on Linux, macOS, and Windows. It downloads cloud images, sets up firmware, and starts the VM with sane defaults so you can focus on the guest.

https://github.com/user-attachments/assets/8aa22fdf-ce1e-4b22-a7fe-6c966786db4a

<p align="center">
  <strong>AnyVM video tour (1:28)</strong> |
  <a href="https://anyvm.org/assets/anyvm-tour.mp4">720p MP4</a> |
  <a href="https://anyvm.org/assets/anyvm-tour-1080p.mp4">1080p MP4</a>
</p>

## 1. Quick launch

- Github CodeSpace:
  
  [![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/anyvm-org/anyvm)
  
  Enable KVM in Codespaces before running:

  ```bash
  sudo chmod o+rw /dev/kvm
  
  sudo apt-get update

  sudo apt-get --no-install-recommends -y install \
  zstd ovmf xz-utils qemu-utils ca-certificates \
  qemu-system-x86 qemu-system-arm qemu-efi-aarch64 \
  qemu-efi-riscv64 qemu-system-misc u-boot-qemu \
  $(apt-cache show qemu-system-riscv >/dev/null 2>&1 && echo qemu-system-riscv) \
  qemu-system-ppc qemu-system-s390x qemu-system-sparc \
  openssh-client
  
  ```

- Google Cloud Shell:

  <a href="https://shell.cloud.google.com/cloudshell/editor?cloudshell_git_repo=https%3A%2F%2Fgithub.com%2Fanyvm-org%2Fanyvm&cloudshell_tutorial=.cloudshell%2Ftutorial.md&show=terminal&ephemeral=true&cloudshell_print=.cloudshell%2Fconsole.md" target="_blank" rel="noopener noreferrer">
  <img src="https://gstatic.com/cloudssh/images/open-btn.svg" alt="Try it Now in Cloud Shell">
</a>


## 2. Quick start (local)

Install from PyPI (installs the `anyvm.py` and `anyvm` commands):

```bash
pip install anyvm.py

anyvm.py --os freebsd
```

On Debian/Ubuntu the system Python refuses `pip install` (PEP 668,
"externally-managed-environment"). Install with pipx instead:

```bash
sudo apt-get install -y pipx
pipx install anyvm.py
pipx ensurepath   # first time only, then re-open the shell

anyvm.py --os freebsd
```

Or use a virtual environment: `python3 -m venv ~/.venvs/anyvm &&
~/.venvs/anyvm/bin/pip install anyvm.py`.

On macOS, install with Homebrew instead (also pulls in `qemu` and `zstd`):

```bash
brew install anyvm-org/tap/anyvm

anyvm --os freebsd
```

On Windows, install with winget. This one is a self-contained build that does
not need Python on the machine at all, and it pulls in `qemu` as a package
dependency, so you can skip 6.3 entirely:

```bash
winget install anyvm-org.anyvm

anyvm --os freebsd
```

anyvm itself installs per-user without elevation, but the QEMU package is a
machine-wide installer, so the command above prompts for UAC. For unattended
or CI installs, skip the dependency and provide QEMU yourself:

```bash
winget install anyvm-org.anyvm --skip-dependencies
```

Or download the single file and run it directly:

```bash


#command line release
python3 anyvm.py --os freebsd
python3 anyvm.py --os freebsd --release 15.1
python3 anyvm.py --os freebsd --release 14.4
python3 anyvm.py --os freebsd --release 14.4 --arch aarch64
python3 anyvm.py --os openbsd --release 7.5 --arch aarch64
python3 anyvm.py --os solaris
python3 anyvm.py --os tribblix
python3 anyvm.py --os ubuntu
python3 anyvm.py --os ubuntu --release 24.04
python3 anyvm.py --os openeuler
python3 anyvm.py --os openeuler --release 24.03-LTS-SP4
python3 anyvm.py --os alpine
python3 anyvm.py --os alpine --release 3.24
python3 anyvm.py --os alpine --release 3.24 --arch aarch64
python3 anyvm.py --os alpine --release 3.24 --arch riscv64
python3 anyvm.py --os almalinux
python3 anyvm.py --os almalinux --release 10 --arch ppc64le
python3 anyvm.py --os rockylinux
python3 anyvm.py --os rockylinux --release 9
python3 anyvm.py --os rockylinux --release 10 --arch aarch64
python3 anyvm.py --os rockylinux --release 10 --arch ppc64le
python3 anyvm.py --os rockylinux --release 10 --arch s390x
python3 anyvm.py --os debian
python3 anyvm.py --os debian --release 13
python3 anyvm.py --os debian --release 13 --arch aarch64
python3 anyvm.py --os debian --release 13 --arch riscv64
python3 anyvm.py --os debian --release 13 --arch ppc64le
python3 anyvm.py --os ghostbsd
python3 anyvm.py --os blissos
python3 anyvm.py --os hardenedbsd                    # HardenedBSD 15-STABLE (amd64)
python3 anyvm.py --os hyprbsd                        # HyprBSD 15.1, FreeBSD + Hyprland (amd64, UEFI)
python3 anyvm.py --os opnsense                       # OPNsense firewall appliance (amd64)

python3 anyvm.py --os hurd                           # Debian GNU/Hurd (amd64)
python3 anyvm.py --os hurd --release 2025 --arch i386

python3 anyvm.py --os plan9                           # Plan 9 (9front, amd64)

python3 anyvm.py --os reactos                         # ReactOS (i386 only, tech preview)

python3 anyvm.py --os libernt                         # LiberNT, a ReactOS fork (x86_64, tech preview)
python3 anyvm.py --os libernt --arch aarch64

python3 anyvm.py --os riscos                          # RISC OS (32-bit armv7 only)

python3 anyvm.py --os redox                           # Redox OS (Rust microkernel, x86_64)

python3 anyvm.py --os nextbsd                         # NextBSD (launchd/Mach, amd64)
python3 anyvm.py --os nextbsd --arch aarch64          # NextBSD (launchd/Mach, arm64)

python3 anyvm.py --os freebsd --release 14.4 --arch riscv64
python3 anyvm.py --os freebsd --release 15.1 --arch riscv64
python3 anyvm.py --os freebsd --release 15.1 --arch powerpc64
python3 anyvm.py --os freebsd --release 15.1 --arch ppc64le

python3 anyvm.py --os netbsd --release 11.0 --arch sparc64
python3 anyvm.py --os netbsd --release 11.0 --arch riscv64
python3 anyvm.py --os netbsd --release 11.1 --arch i386      # also 10.2, 11.0
python3 anyvm.py --os netbsd --release 11.1 --arch powerpc   # NetBSD/macppc, also 11.0
python3 anyvm.py --os netbsd --release 11.1 --arch alpha
python3 anyvm.py --os openbsd --release 7.9 --arch sparc64

python3 anyvm.py --os ubuntu --release 24.04 --arch aarch64
python3 anyvm.py --os ubuntu --release 24.04 --arch riscv64
python3 anyvm.py --os ubuntu --release 24.04 --arch s390x
python3 anyvm.py --os ubuntu --release 24.04 --arch ppc64le

python3 anyvm.py --os openeuler --release 24.03-LTS-SP4 --arch aarch64
python3 anyvm.py --os openeuler --release 25.09 --arch riscv64
python3 anyvm.py --os openeuler --release 24.03-LTS-SP4 --arch loongarch64



#desktop release

python3 anyvm.py --os freebsd  --release 15.1-xfce
python3 anyvm.py --os freebsd  --release 15.1-gnome
python3 anyvm.py --os freebsd  --release 15.1-kde6

python3 anyvm.py --os openbsd  --release 7.9-xfce
python3 anyvm.py --os openbsd  --release 7.9-gnome
python3 anyvm.py --os openbsd  --release 7.9-kde6
python3 anyvm.py --os openbsd  --release 7.9-mate
python3 anyvm.py --os openbsd  --release 7.9-lxqt
python3 anyvm.py --os openbsd  --release 7.9-lumina
python3 anyvm.py --os openbsd  --release 7.9-enlightenment

python3 anyvm.py --os ghostbsd                       # MATE (default)
python3 anyvm.py --os ghostbsd --release 26.1-xfce
python3 anyvm.py --os ghostbsd --release 26.1-gershwin

python3 anyvm.py --os nextbsd --release continuous-desktop            # NextBSD Desktop Preview (amd64)
python3 anyvm.py --os nextbsd --release continuous-desktop --arch aarch64

# BlissOS (Android-x86): root ssh + the Android desktop on the VNC console
# -v folder sync uses scp (the only backend the Android guest supports).
python3 anyvm.py --os blissos                        # latest (16, Android 13)
python3 anyvm.py --os blissos --release 15           # Android 12L
python3 anyvm.py --os blissos --release 14           # Android 11



# Run a command inside the VM (everything after `--` is sent to the VM via ssh):
python3 anyvm.py --os freebsd -- uname -a
```

## 3. Run in a Docker container

Prefer containers? Use the Dockerized wrapper.

```bash
docker run --rm -it ghcr.io/anyvm-org/anyvm:latest --os freebsd
```

More examples and tags: https://github.com/anyvm-org/docker

## 4. Guest build matrix (CI)

| Guest | x86_64 | aarch64 (arm64) | riscv64 | powerpc64 | sparc64 | s390x | loongarch64 | Builder |
|-------|--------|-----------------|---------|-----------|---------|-------|-------------|---------|
| Ubuntu<br>[![Test Ubuntu](https://github.com/anyvm-org/anyvm/actions/workflows/ubuntu.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/ubuntu.yml) | ✅ | ✅ | ✅ | ✅ | — | ✅ | — | [![Build Ubuntu](https://github.com/anyvm-org/ubuntu-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/ubuntu-builder) |
| OpenEuler<br>[![Test openEuler](https://github.com/anyvm-org/anyvm/actions/workflows/openeuler.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/openeuler.yml) | ✅ | ✅ | ✅ | — | — | — | ✅ | [![Build openEuler](https://github.com/anyvm-org/openeuler-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/openeuler-builder) |
| Debian<br>[![Test Debian](https://github.com/anyvm-org/anyvm/actions/workflows/debian.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/debian.yml) | ✅ | ✅ | ✅ (13 only) | ✅ (ppc64le) | — | — | — | [![Build Debian](https://github.com/anyvm-org/debian-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/debian-builder) |
| Rocky Linux<br>[![Test Rocky Linux](https://github.com/anyvm-org/anyvm/actions/workflows/rockylinux.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/rockylinux.yml) | ✅ | ✅ | — | ✅ (ppc64le, 10 only) | — | ✅ | — | [![Build Rocky Linux](https://github.com/anyvm-org/rockylinux-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/rockylinux-builder) |
| AlmaLinux<br>[![Test AlmaLinux](https://github.com/anyvm-org/anyvm/actions/workflows/almalinux.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/almalinux.yml) | ✅ | ✅ | — | ✅ (ppc64le, 10 only) | — | ✅ | — | [![Build AlmaLinux](https://github.com/anyvm-org/almalinux-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/almalinux-builder) |
| Alpine<br>[![Test Alpine](https://github.com/anyvm-org/anyvm/actions/workflows/alpine.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/alpine.yml) | ✅ | ✅ | ✅ (3.24 only) | — | — | — | — | [![Build Alpine](https://github.com/anyvm-org/alpine-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/alpine-builder) |
| FreeBSD<br>[![Test FreeBSD](https://github.com/anyvm-org/anyvm/actions/workflows/freebsd.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/freebsd.yml) | ✅ | ✅ | ✅ | ✅ (+ppc64le) | — | — | — | [![Build FreeBSD](https://github.com/anyvm-org/freebsd-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/freebsd-builder) |
| HardenedBSD<br>[![Test HardenedBSD](https://github.com/anyvm-org/anyvm/actions/workflows/hardenedbsd.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/hardenedbsd.yml) | ✅ | — | — | — | — | — | — | [![Build HardenedBSD](https://github.com/anyvm-org/hardenedbsd-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/hardenedbsd-builder) |
| HyprBSD<br>[![Test HyprBSD](https://github.com/anyvm-org/anyvm/actions/workflows/hyprbsd.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/hyprbsd.yml) | ✅ | — | — | — | — | — | — | [![Build HyprBSD](https://github.com/anyvm-org/hyprbsd-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/hyprbsd-builder) |
| OPNsense<br>[![Test OPNsense](https://github.com/anyvm-org/anyvm/actions/workflows/opnsense.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/opnsense.yml) | ✅ | — | — | — | — | — | — | [![Build OPNsense](https://github.com/anyvm-org/opnsense-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/opnsense-builder) |
| OpenBSD<br>[![Test OpenBSD](https://github.com/anyvm-org/anyvm/actions/workflows/openbsd.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/openbsd.yml) | ✅ | ✅ | ✅ | — | ✅ | — | — | [![Build OpenBSD](https://github.com/anyvm-org/openbsd-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/openbsd-builder) |
| NetBSD<br>[![Test NetBSD](https://github.com/anyvm-org/anyvm/actions/workflows/netbsd.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/netbsd.yml) | ✅ (+i386) | ✅ | ✅ | ✅ (powerpc, 11.0 and 11.1) | ✅ | — | — | [![Build NetBSD](https://github.com/anyvm-org/netbsd-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/netbsd-builder) |
| DragonFlyBSD<br>[![Test DragonflyBSD](https://github.com/anyvm-org/anyvm/actions/workflows/dragonflybsd.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/dragonflybsd.yml) | ✅ | — | — | — | — | — | — | [![Build DragonflyBSD](https://github.com/anyvm-org/dragonflybsd-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/dragonflybsd-builder) |
| MidnightBSD<br>[![Test MidnightBSD](https://github.com/anyvm-org/anyvm/actions/workflows/midnightbsd.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/midnightbsd.yml) | ✅ | — | — | — | — | — | — | [![Build MidnightBSD](https://github.com/anyvm-org/midnightbsd-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/midnightbsd-builder) |
| GhostBSD<br>[![Test GhostBSD](https://github.com/anyvm-org/anyvm/actions/workflows/ghostbsd.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/ghostbsd.yml) | ✅ | — | — | — | — | — | — | [![Build GhostBSD](https://github.com/anyvm-org/ghostbsd-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/ghostbsd-builder) |
| NextBSD<br>[![Test NextBSD](https://github.com/anyvm-org/anyvm/actions/workflows/nextbsd.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/nextbsd.yml) | ✅ | ✅ | — | — | — | — | — | [![Build NextBSD](https://github.com/anyvm-org/nextbsd-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/nextbsd-builder) |
| Solaris<br>[![Test Solaris](https://github.com/anyvm-org/anyvm/actions/workflows/solaris.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/solaris.yml) | ✅ | — | — | — | — | — | — | [![Build Solaris](https://github.com/anyvm-org/solaris-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/solaris-builder) |
| OmniOS<br>[![Test OmniOS](https://github.com/anyvm-org/anyvm/actions/workflows/omnios.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/omnios.yml) | ✅ | — | — | — | — | — | — | [![Build OmniOS](https://github.com/anyvm-org/omnios-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/omnios-builder) |
| OpenIndiana<br>[![Test OpenIndiana](https://github.com/anyvm-org/anyvm/actions/workflows/openindiana.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/openindiana.yml) | ✅ | — | — | — | — | — | — | [![Build OpenIndiana](https://github.com/anyvm-org/openindiana-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/openindiana-builder) |
| Tribblix<br>[![Test Tribblix](https://github.com/anyvm-org/anyvm/actions/workflows/tribblix.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/tribblix.yml) | ✅ | — | — | — | — | — | — | [![Build Tribblix](https://github.com/anyvm-org/tribblix-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/tribblix-builder) |
| Haiku<br>[![Test Haiku](https://github.com/anyvm-org/anyvm/actions/workflows/haiku.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/haiku.yml) | ✅ | — | — | — | — | — | — | [![Build Haiku](https://github.com/anyvm-org/haiku-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/haiku-builder) |
| BlissOS (Android)<br>[![Test BlissOS](https://github.com/anyvm-org/anyvm/actions/workflows/blissos.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/blissos.yml) | ✅ | — | — | — | — | — | — | [![Build BlissOS](https://github.com/anyvm-org/blissos-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/blissos-builder) |
| GNU Hurd (Debian)<br>[![Test Hurd](https://github.com/anyvm-org/anyvm/actions/workflows/hurd.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/hurd.yml) | ✅ (+i386) | — | — | — | — | — | — | [![Build Hurd](https://github.com/anyvm-org/hurd-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/hurd-builder) |
| Plan 9 (9front)<br>[![Test Plan 9](https://github.com/anyvm-org/anyvm/actions/workflows/plan9.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/plan9.yml) | ✅ | — | — | — | — | — | — | [![Build Plan 9](https://github.com/anyvm-org/plan9-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/plan9-builder) |
| ReactOS<br>[![Test ReactOS](https://github.com/anyvm-org/anyvm/actions/workflows/reactos.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/reactos.yml) | ✅ (i386 only) | — | — | — | — | — | — | [![Build ReactOS](https://github.com/anyvm-org/reactos-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/reactos-builder) |
| LiberNT<br>[![Test LiberNT](https://github.com/anyvm-org/anyvm/actions/workflows/libernt.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/libernt.yml) | ✅ | ✅ | — | — | — | — | — | [![Build LiberNT](https://github.com/anyvm-org/libernt-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/libernt-builder) |
| RISC OS<br>[![Test RISC OS](https://github.com/anyvm-org/anyvm/actions/workflows/riscos.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/riscos.yml) | — | ✅ (armv7 only) | — | — | — | — | — | [![Build RISC OS](https://github.com/anyvm-org/riscos-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/riscos-builder) |
| Redox OS<br>[![Test Redox](https://github.com/anyvm-org/anyvm/actions/workflows/redox.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/redox.yml) | ✅ | — | — | — | — | — | — | [![Build Redox](https://github.com/anyvm-org/redox-builder/actions/workflows/build.yml/badge.svg)](https://github.com/anyvm-org/redox-builder) |

Each column also covers the 32-bit member of its own family, marked in the cell where one exists, rather than earning the table an extra axis. The `x86_64` column covers `i386`: those images run `qemu-system-i386`, which ships in the same QEMU package as the x86_64 emulator, so any host that runs x86_64 guests runs them too. ReactOS is published for `i386` only (`--os reactos` resolves to it on its own); Hurd ships both, and its 32-bit image needs `--arch i386` spelled out, as do NetBSD's (10.2, 11.0 and 11.1). The `aarch64` column likewise covers 32-bit `armv7`, which today means RISC OS and only RISC OS: it is a Raspberry Pi 2 guest running on `qemu-system-arm -M raspi2b`, so unlike the i386 case it is a *different* QEMU binary and a fixed board rather than a configurable machine. `--os riscos` resolves to `armv7` by itself. The `powerpc64` column covers 32-bit `powerpc` the same way, which today means NetBSD/macppc 11.0 and 11.1 on `qemu-system-ppc -M mac99` (`--arch powerpc`). NetBSD 11.1 is also the one `alpha` guest (`qemu-system-alpha -M clipper`, `--arch alpha`); with a single guest it is noted here rather than given a column. Both run under TCG only.

## 5. Host support

| Host | x86_64 guests | aarch64 guests | riscv64 guests | s390x guests | powerpc64 guests | sparc64 guests | loongarch64 guests |
|------|---------------|----------------|----------------|--------------|------------------|----------------|--------------------|
| Linux x86_64 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Linux aarch64 (arm64)  | — | ✅ | — | — | — | — | — |
| Linux s390x (IBM Z)  | — | — | — | ✅ (KVM) | — | — | — |
| MacOS Apple silicon  | ✅ | ✅ | — | — | — | — | — |
| Windows x86_64 Native | ✅ | — | — | — | — | — | — |
| Windows x86_64 WSL | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

32-bit powerpc (NetBSD 11.0 and 11.1) and alpha (NetBSD 11.1) guests follow the `sparc64 guests` column: TCG only, on the hosts marked there.

i386 guests (ReactOS, Hurd's i386 image and NetBSD's i386 images) follow the `x86_64 guests` column: they run `qemu-system-i386`, which ships in the same QEMU package as the x86_64 emulator, so any host that runs x86_64 guests runs i386 guests too. On a Windows host anyvm launches them on `qemu-system-x86_64.exe` instead and says so, because Windows QEMU builds WHPX into that binary only.

LiberNT x86_64 is the one guest that skips KVM on some Linux hosts: when the host is an AMD CPU running as a Hyper-V guest (WSL2, or a Linux VM on Hyper-V or Azure), anyvm runs it under TCG and says so, unless `--cpu-type` is given. Hyper-V's nested AMD-V now and then lets a guest write to CR8 through without the VM exit KVM asked for, KVM then puts its stale value back, and LiberNT's Debug kernel bug-checks on the IRQL mismatch about 30 seconds into every boot. Intel hosts and bare-metal AMD hosts keep KVM.


## 6. Install dependencies

### 6.1 Linux (apt-based) [![Test](https://github.com/anyvm-org/anyvm/actions/workflows/test.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/test.yml)

```bash
sudo apt-get --no-install-recommends -y install \
  zstd ovmf xz-utils qemu-utils ca-certificates \
  qemu-system-x86 qemu-system-arm qemu-efi-aarch64 \
  qemu-efi-riscv64 qemu-system-misc u-boot-qemu \
  $(apt-cache show qemu-system-riscv >/dev/null 2>&1 && echo qemu-system-riscv) \
  qemu-system-ppc qemu-system-s390x qemu-system-sparc \
  ssh-client
```

The `$(apt-cache show ...)` line adds `qemu-system-riscv` where it exists:
from Ubuntu 25.10 / Debian 13 on, the riscv64 emulator ships in that
package instead of `qemu-system-misc`, and older releases have no such
package. Do not use `qemu-system-riscv64` or `qemu-system-aarch64` as
package names: those are the binaries, and Ubuntu 26.04 has them only as
virtual packages that apt refuses to install.

### 6.2 macOS [![MacOS](https://github.com/anyvm-org/anyvm/actions/workflows/testmacos.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/testmacos.yml)

```bash
brew install qemu
```

Not needed when anyvm was installed from the Homebrew tap
(`brew install anyvm-org/tap/anyvm`) -- that already installs `qemu`
and `zstd` as dependencies.

### 6.3 Windows [![Windows](https://github.com/anyvm-org/anyvm/actions/workflows/testwindows.yml/badge.svg)](https://github.com/anyvm-org/anyvm/actions/workflows/testwindows.yml)

- Download QEMU for Windows: https://www.qemu.org/download/#windows or https://qemu.weilnetz.de/w64/
- Or install with winget:

```bash
winget install SoftwareFreedomConservancy.QEMU
```

- Or install with MSYS2 pacman:

```bash
pacman.exe -S --noconfirm mingw-w64-ucrt-x86_64-qemu
```

- Or install with Chocolatey. Pin the version: the qemu 2026.12.5 package
  stops on a "Failed loading SDL3 library" error dialog at every start.

```bash
choco install qemu --version=2026.8.11
```

## 7. Notes

- Hardware virtualization (KVM, HVF, or Hyper-V) is applied automatically when available for best performance.
- On a nested AMD KVM host (e.g. KVM inside WSL2 / Hyper-V), AVX512 is
  dropped from `-cpu host` automatically: nested AMD-V corrupts the guest's
  AVX512 state, which makes modern guests (Ubuntu 26.04+) randomly
  segfault. Bare-metal hosts keep full AVX512; override with `--cpu-type`.
- Proxy support: if `http_proxy` / `https_proxy` / `all_proxy` (or their
  uppercase forms) are set in the environment, AnyVM automatically detects
  them and downloads images and tools through the proxy. Both HTTP proxies
  (`http://host:port`) and SOCKS5 proxies (`socks5://` local DNS,
  `socks5h://` proxy-side DNS, with optional `user:pass@`) are supported
  natively; `no_proxy` is honored. SOCKS4 is not supported.
- Click the quick launch buttons above to start in a ready-to-use cloud environment.

## 8. VNC Web UI (Display)

AnyVM includes a built-in, premium VNC Web UI that allows you to access the VM's graphical console directly from your browser.

<img width="1362" height="879" alt="xfce" src="https://github.com/user-attachments/assets/793e9341-4602-4ca0-b098-d5e29fab59f9" />


<img width="2348" height="1660" alt="image" src="https://github.com/user-attachments/assets/7f334153-5c89-4323-b6e8-86a1467c80df" />


- **Automatic Launch**: Enabled by default (unless `--vnc off` is specified). AnyVM automatically starts a VNC-to-Web proxy.
- **Modern Interface**: Features a sleek dark mode, glassmorphism aesthetics, and smooth animations.
  - **Clipboard Support**: Use the "Paste Text" button or `Ctrl+V` to send your local clipboard to the VM.
  - **Special Keys**: Dedicated "Ctrl+Alt+Del" button.
  - **Fullscreen**: Toggle fullscreen mode for an immersive experience.
  - **Stats**: Real-time FPS and latency monitoring.
- **Accessibility**: Available at `http://localhost:6080` by default. If the port is occupied, AnyVM will automatically try the next available port (e.g., 6081, 6082).
- **Security**: Protect your VNC session with `--vnc-password <pwd>`. When set, the browser will prompt for credentials when accessing the Web UI. (Note: The **username can be anything**, but the **password must be correct**).
- **Remote Access**: Use `--remote-vnc` to automatically create a public, secure tunnel (via Cloudflare, Localhost.run, Pinggy, or Serveo) to access your VM's display from anywhere in the world. (In Google Cloud Shell, this is enabled by default; use `--remote-vnc no` to disable).

## 9. CLI options (with examples)

All examples below use `python3 anyvm.py ...`. You can also run `python3 anyvm.py --help` to see the built-in help.

### Required

- `--os <name>`: Target guest OS (required).
  - Supported: `freebsd` / `hardenedbsd` / `hyprbsd` / `opnsense` / `ghostbsd` / `openbsd` / `netbsd` / `dragonflybsd` / `midnightbsd` / `nextbsd` / `solaris` / `omnios` / `openindiana` / `tribblix` / `haiku` / `ubuntu` / `debian` / `rockylinux` / `almalinux` / `openeuler` / `alpine` / `blissos` / `hurd` / `plan9` / `reactos` / `libernt` / `riscos` / `redox`
  - Example:
    - `python3 anyvm.py --os freebsd`

### Release / arch / resources

- `--release <ver>`: Guest release version. If omitted, anyvm auto-selects an available release.
  - Example: `python3 anyvm.py --os freebsd --release 14.4`
  - Matched case-insensitively, so `--release 24.03-lts-sp4` also finds
    openEuler's `24.03-LTS-SP4`; the published spelling is used from then on.

- `--arch <arch>`: Guest architecture.
  - Common values: `x86_64` / `i386` / `aarch64` / `armv7` / `riscv64` / `s390x` /
    `powerpc64` / `ppc64le` / `sparc64` / `loongarch64` / `powerpc` / `alpha`
  - `i386` is the 32-bit x86 target (`qemu-system-i386`): ReactOS ships only
    this arch, Hurd offers it alongside amd64 and NetBSD alongside x86_64
    (10.2, 11.0 and 11.1). A `reactos` guest defaults to `i386` because that
    is all it has; every other guest defaults to the host architecture, so
    Hurd's and NetBSD's 32-bit images need `--arch i386` spelled out.
  - `armv7` is the 32-bit ARM target (`qemu-system-arm`) and today only RISC OS
    uses it. `--os riscos` resolves to it on its own, so the flag is never
    needed. Note the spelling: `arm` is an alias that rewrites to `aarch64`,
    which is a different guest entirely, so `--arch armv7` is the only form
    that reaches a RISC OS image.
  - Example: `python3 anyvm.py --os openbsd --release 7.5 --arch aarch64`
  - Notes for ubuntu guests on emulated arches (always TCG, slow):
    - `aarch64` defaults to `-cpu cortex-a72` (distro QEMU 8.2 aborts with a
      `regime_is_user` assertion when the 26.04 kernel uses VHE under
      `-cpu max`).
    - `riscv64` 26.04 requires QEMU >= 9.1 (`-cpu rva23s64` is selected
      automatically; the RVA23 userspace baseline and the 7.0 kernel do not
      run on QEMU 8.2). 22.04 / 24.04 work on stock QEMU.
    - `s390x` works best with QEMU >= 10; the distro 8.2 intermittently
      freezes guest systemd at startup (a TCG-only bug). On a real IBM Z
      host with `/dev/kvm`, KVM is used automatically (`-cpu host`) and
      stock QEMU is fine.
    - `ppc64le` 22.04 requires QEMU >= 10; under the distro 8.2 pseries TCG
      the jammy python3.10 segfaults (every cloud-init / apt run crashes).
      24.04 / 26.04 work on stock QEMU.
    - For the riscv64 26.04, s390x and ppc64le 22.04 cases, on Linux x86_64
      hosts anyvm.py automatically downloads and uses pinned QEMU 10.2.3
      whenever the system QEMU is too old -- no manual setup needed.
      [ubuntu-builder](https://github.com/anyvm-org/ubuntu-builder) compiles
      these from source in its release-files job (they are no longer
      committed to git) and publishes them as release assets; see its
      `files/README.md`.
  - `openeuler --arch loongarch64` (always TCG, slow): needs the EDK2
    LoongArch firmware (`edk2-loongarch64-code.fd`), which QEMU only bundles
    since 9.2, and distro packages may leave out (Ubuntu 26.04's QEMU 10.2.1
    has none). On Linux x86_64 hosts anyvm.py automatically downloads and
    uses a pinned QEMU 10.2.3 whenever the system QEMU is too old or comes
    without that firmware (unless `--firmware` is given) -- no manual setup
    needed.
    [openeuler-builder](https://github.com/anyvm-org/openeuler-builder)
    compiles it from source in its release-files job and publishes it as a
    release asset; see its `files/README.md`.
  - `openbsd --arch sparc64`: anyvm.py automatically downloads the patched
    OpenBIOS firmware the image needs (QEMU's bundled OpenBIOS crashes every
    OpenBSD >= 7.3 sparc64 kernel on cold boot) and passes it via `-bios`.
    [openbsd-builder](https://github.com/anyvm-org/openbsd-builder) rebuilds
    it from source in its release-files job and publishes it as a release
    asset; see its `bios/README.md`.
  - `--arch aarch64` on a host whose edk2 firmware is a 2025.08 or later
    build (Ubuntu 26.04's `qemu-efi-aarch64` 2025.11, Fedora 43's
    `edk2-aarch64` 20260213): builds 2025.08 - 2026.04 hang right after
    their banner under `-cpu max`, the default CPU model for most aarch64
    guests -- an LPA2 bug in ArmVirtQemu's early page tables,
    tianocore/edk2#11962, fixed in edk2-stable202605 -- and on QEMU 10.2.1
    2026.05 raises a `Synchronous Exception` when the loaders of FreeBSD 12.4
    and openEuler 22.03 (GRUB 2.06) hand over to the kernel. anyvm.py reads
    the build stamp from the host's `QEMU_EFI.fd` and, for those builds,
    boots with Ubuntu 24.04's edk2 2024.02 firmware instead: the unmodified
    `QEMU_EFI.fd` from Ubuntu's `qemu-efi-aarch64` 2024.02-2ubuntu0.9
    package, published by
    [anyvm-org/firmware](https://github.com/anyvm-org/firmware) and
    downloaded once into the VM's directory (2 MB, sha256-pinned). An explicit
    `--firmware` always wins, and it also takes a URL, so `--firmware
    https://github.com/anyvm-org/firmware/releases/download/v0.0.2/QEMU_EFI-2024.02-2ubuntu0.9.fd`
    forces that firmware on any host.
  - `netbsd --release 9.x --arch aarch64` boots with `-machine ...,acpi=off`,
    i.e. from the device tree: through ACPI, QEMU 10.2.1 hangs it right after
    its interrupt controller attaches (with or without the GICv3 ITS, and on
    GICv2 too).
  - `freebsd --release 13.2 ... 14.3 --arch riscv64` runs on
    `-cpu rv64,sstc=off` when QEMU is 10.1 or newer: with Sstc, QEMU 10.2.1
    hangs those releases right after the last PCI device attaches (QEMU 8.2,
    and FreeBSD 14.4 and later, are fine with it).
  - `netbsd --arch sparc64`: host-dir sync (`-v`) defaults to `scp`
    (override with `--sync`). The QEMU sun4u machine boots only off the
    CMD646 PCI IDE, whose TCG emulation loses interrupts under sustained
    concurrent net+disk DMA -- a live `sshfs`/`nfs` mount drives exactly that
    and wedges the guest, and the 11.0 base image ships no `rsync`. A one-shot
    `scp` avoids both. (sparc64 is headless / console-only on either OS.)
  - `netbsd --arch powerpc` (NetBSD/macppc on QEMU `mac99`, TCG): anyvm.py
    boots it on the OpenBIOS from QEMU 11.1, which
    [netbsd-builder](https://github.com/anyvm-org/netbsd-builder) publishes
    beside the image as the `openbios-ppc` release asset and anyvm passes via
    `-bios` (the OpenBIOS bundled with older QEMU cannot match the boot disk
    to the kernel's bootpath, so the kernel finds no root). The guest gets
    one CPU and at most 256 MB: mac99 has one CPU, and the macppc kernel
    panics inside OpenBIOS with more memory. Console only.
  - `netbsd --arch alpha` (QEMU `clipper`, TCG): clipper has no SRM console
    to boot the disk from, so anyvm.py loads NetBSD's GENERIC kernel
    directly, from the `netbsd-<release>-alpha-kernel` release asset
    netbsd-builder publishes beside the image. One CPU: with more, the
    guest's sshd intermittently fails to start. Console only.

- `--mem <MB>`: Memory size in MB (default: 4096 when the host has more than 4 GB of RAM, else 2048).
  - Example: `python3 anyvm.py --os freebsd --mem 4096`

- `--cpu <num>`: vCPU count (default: host core count, capped at 8 when hardware acceleration is available and at 2 under TCG; pass `--cpu` explicitly for more).
  - Example: `python3 anyvm.py --os freebsd --cpu 4`

- `--cpu-type <type>`: QEMU CPU model (e.g. `host`, `cortex-a72`).
  - Example: `python3 anyvm.py --os openbsd --arch aarch64 --cpu-type cortex-a72`

### Images / builders

- `--builder <ver>`: Pin a specific builder version (used to download matching cloud images).
  - Example: `python3 anyvm.py --os netbsd --builder 2.0.1`

- `--qcow2 <path>`: Use a local qcow2 image (skip downloading).
  - Example: `python3 anyvm.py --os freebsd --qcow2 .\\output\\freebsd\\freebsd-14.4.qcow2`

- `--snapshot`: Enable QEMU snapshot mode. Changes made to the disk are not saved. 
  - Works with `--cache-dir` to run directly from the cache without copying to the data directory.
  - Example: `python3 anyvm.py --os freebsd --snapshot`

### Networking (user-mode networking / slirp)

- `--ssh-port <port>` / `--sshport <port>`: Host port forwarded to guest SSH (`:22`). If omitted, anyvm auto-picks a free port.
  - Example: `python3 anyvm.py --os freebsd --ssh-port 10022`

- `--ssh-name <name>`: Add an extra SSH alias name for convenience (so you can `ssh <name>`).
  - Example: `python3 anyvm.py --os freebsd --ssh-name myvm`

- `--host-ssh-port <port>`: The host SSH port as reachable from the guest (default: 22). Used for generating a `Host host` entry inside the guest.
  - Example: `python3 anyvm.py --os freebsd --host-ssh-port 2222`

- `-p <mapping>`: Additional port forwards (repeatable).
  - Form 1: `host:guest` (TCP by default)
    - Example: `python3 anyvm.py --os freebsd -p 8080:80`
  - Form 2: `tcp:host:guest`
    - Example: `python3 anyvm.py --os freebsd -p tcp:8443:443`
  - Form 3: `udp:host:guest`
    - Example: `python3 anyvm.py --os freebsd -p udp:5353:5353`

- `--public`: Listen on `0.0.0.0` for forwarded ports instead of `127.0.0.1`.
  - Example: `python3 anyvm.py --os freebsd --public -p 8080:80`

- `--enable-ipv6`: Enable IPv6 in QEMU user networking (slirp).
  - Default: IPv6 is disabled (anyvm adds `ipv6=off` to `-netdev user,...`).
  - Example: `python3 anyvm.py --os freebsd --enable-ipv6`

- `--dns-server <ip>`: DNS server (IPv4) the guest uses. Repeatable.
  - Example: `python3 anyvm.py --os freebsd --dns-server 1.1.1.1 --dns-server 8.8.8.8`
  - anyvm puts them into the DHCP replies that the guest gets while it boots. After a reboot inside the guest the default applies again.
  - Set inside the guest once it is up instead: LiberNT, OPNsense, OpenIndiana 202510, Redox (first server only), and the images before NetBSD 2.3.3, OmniOS 2.1.5 and Tribblix 2.0.9 (builder versions).
  - Conflicts with `--console`, `--attach` and `--mon off`.
  - Default: the host's DNS, through QEMU. The OpenIndiana 202510 image has `1.1.1.1` and `8.8.8.8` instead.

### Shared folders (-v) and sync mode (--sync)

- `-v <host:guest>`: Add a shared/synced folder mapping (repeatable).
  - Linux/macOS example: `python3 anyvm.py --os freebsd -v $(pwd):/data`
  - Windows example: `python3 anyvm.py --os freebsd -v D:\\data:/data`

- `--sync <mode>`: Sync mechanism used for `-v`. Strictly validated.
  - Supported: `rsync` (default), `sshfs`, `nfs`, `sys-nfs`, `scp`, `tar`, `9p`. Empty string also defaults to `rsync`. Any other value will cause an error.
  - `9p` is the Plan 9 (9front) folder-sync backend and its default: the host mounts the guest's exportfs 9P share over the Linux kernel v9fs client (`mount -t 9p`, needs root/sudo), so it works on a **Linux host only**. On Windows/macOS hosts a plan9 guest still boots and runs commands, but `-v` folder sync is skipped.
  - `tar` streams each `-v` tree as a ustar archive over the guest's own remote-exec channel (ssh where there is an sshd, otherwise the guest's telnetd): host -> guest at boot, then guest -> host once the passthrough command finishes. It is a one-shot copy in each direction, not a live mount, so it needs no mount privileges and no host kernel support and works from a Linux, macOS or Windows host. The pull-back is skipped in `--detach` mode (the VM stays up for later commands) and when no guest command ran. It is the default, and the only backend, for the four guests with no sshd at all: ReactOS ships no sshd, no 9P client and no working NFS client; LiberNT, its fork, ships no sshd either and is driven over the same baked telnet server; RISC OS ships no remote-access server of any kind (its whole networking stack is clients plus SMB and Acorn Access); and Redox OS ships none either. So `rsync` / `sshfs` / `scp` / `nfs` are unavailable on all four. On RISC OS and Redox the far side of the telnet channel is not a stock telnetd but the builder's own agent, which parses the tar command itself rather than handing it to a shell. Guest paths follow the guest: RISC OS paths on RISC OS (`$.work`, not `/work`), ordinary Unix paths on Redox (`/work`).
  - `nfs` runs the bundled user-space NFS server ([anyvm-org/nfsd](https://github.com/anyvm-org/nfsd), a single pure-Python file downloaded on demand, serving NFSv3/v4 plus a portmapper): no kernel nfsd, no root needed, works on Linux/macOS/Windows hosts (`mynfs` is an accepted alias). Most guests mount it with their NFSv4 client (FreeBSD family, illumos family, Linux). OpenBSD/NetBSD/DragonFlyBSD guests are NFSv3-only and mount it through its portmapper on port 111 -- free and unprivileged on Windows/macOS hosts, but usually owned by the system rpcbind (or root-only) on Linux hosts: use `sys-nfs` for these three guests on a Linux host. There is no automatic fallback between the two backends.
  - `sys-nfs` forces the host kernel NFS server for every guest. Needs a Linux host with root/sudo and the kernel NFS server installed; not available on macOS/Windows hosts.
  - Examples:
    - `python3 anyvm.py --os freebsd --sync rsync -v $(pwd):/data`
    - `python3 anyvm.py --os solaris --sync scp -v D:\\data:/data`
    - `python3 anyvm.py --os freebsd --sync nfs -v D:\\data:/data`
    - `python3 anyvm.py --os plan9 --sync 9p -v $(pwd):/usr/glenda/work` (Linux host)
    - `python3 anyvm.py --os reactos --sync tar -v $(pwd):C:\work` (the ReactOS default; the guest side is a Windows-style path)
    - `python3 anyvm.py --os libernt --sync tar -v $(pwd):C:\work` (the LiberNT default; same channel and paths as ReactOS)
    - `python3 anyvm.py --os redox --sync tar -v $(pwd):/work` (the Redox default; ordinary Unix paths)

### Console / display / debugging

- `--console` / `-c`: Run in the foreground (console mode).
  - Example: `python3 anyvm.py --os freebsd --console`

- `--detach` / `-d`: Run in the background (do not auto-enter SSH).
  - Example: `python3 anyvm.py --os freebsd --detach`

- `--serial <port>`: Expose the guest serial console via a host TCP port (if omitted, auto-select starting at 7000).
  - Example: `python3 anyvm.py --os freebsd --serial 7000`

- `--vnc <display>`: Enable VNC (e.g. `0` means `:0` / port 5900). 
  - **VNC Web UI**: Enabled by default starting at port `6080` (auto-increments if busy). Use `--vnc off` to disable.
  - Example: `python3 anyvm.py --os freebsd --vnc 0`

- `--vnc-password <pwd>`: Set a password for the VNC Web UI. Empty or omitted means no password. (Note: On the login page, the **username can be anything**, but the **password must be correct**).
  - Example: `python3 anyvm.py --os freebsd --vnc-password mysecret`

- `--remote-vnc`: Create a public tunnel for the VNC Web UI using Cloudflare, Localhost.run, Pinggy, or Serveo.
  - Example: `python3 anyvm.py --os freebsd --remote-vnc`
  - Advanced: Use `cf`, `lhr`, `pinggy`, or `serveo` to specify a service: `python3 anyvm.py --os freebsd --remote-vnc cf`
  - Disable: Use `no` to disable (e.g., in Google Cloud Shell where it's default): `python3 anyvm.py --os freebsd --remote-vnc no`

- `--mon <port>`: Expose the QEMU monitor via telnet on localhost.
  - Example: `python3 anyvm.py --os freebsd --mon 4444`

- `--debug`: Enable verbose debug logging.
  - Example: `python3 anyvm.py --os freebsd --debug`

### Boot / platform

- `--uefi`: Enable UEFI boot (FreeBSD enables this implicitly).
  - Example: `python3 anyvm.py --os freebsd --uefi`

- `--disktype <type>`: Disk interface type (e.g. `virtio`, `ide`).
  - Example: `python3 anyvm.py --os dragonflybsd --disktype ide`
  - `redox` runs its IDE disk with `cache.no-flush=on`: Redox 0.9.0's IDE
    driver gives every ATA command 1 s and flushes after each write, and
    QEMU finishes a guest flush only once the host has synced the image, so
    a host sync slower than that leaves the root filesystem unmountable
    (reproduced locally by delaying one host sync by 1.5 s; the same error
    broke the Redox CI job on ubuntu-26.04 runners). Guest writes still
    reach the host page cache, so only a host crash could lose them.

- `--boot-timeout-sec <n>`: Boot timeout in seconds before QEMU is killed and retried once. Default: `600` (10 minutes).
  - Exception: OpenBSD on `aarch64` defaults to `1200` (20 minutes) because it boots much slower under emulation.
  - Exception: when running under TCG (no hardware acceleration -- e.g. Windows runners with chocolatey QEMU, or any host without `/dev/kvm` / HVF / WHPX), the default is bumped to `1800` (30 minutes). TCG is 10-50x slower than KVM, and heavy guests like Solaris or DragonFlyBSD often need more time to boot.
  - Both exceptions only apply when `--boot-timeout-sec` is not explicitly passed; an explicit value always wins.
  - Useful for slow hosts (emulated arches, low-resource CI runners) or for failing fast in tests.
  - Example: `python3 anyvm.py --os openbsd --boot-timeout-sec 1200`

- `--enable-pmu`: Expose the host PMU (performance monitoring unit / hardware performance counters) to the guest.
  - **Disabled by default.** Exposing the host PMU via `-cpu host` can trigger intermittent `#GP`-in-`wrmsr` crashes during early guest boot when the host CPU generation exposes PMU MSRs that KVM refuses writes to. DragonFlyBSD is the most affected guest; this manifested as random boot failures across CI runners with different Intel CPU generations.
  - Only applies to x86_64 with hardware acceleration (`kvm` / `whpx` / `hvf`). TCG and non-x86 arches are unaffected.
  - Pass `--enable-pmu` if you need `perf` / `pmcstat` / VTune or similar profilers to work inside the guest.
  - Example: `python3 anyvm.py --os ubuntu --enable-pmu -- perf stat ls`

- `--tcg`: Force pure software emulation (no KVM / HVF / WHPX). Slow; useful when hardware acceleration is unavailable or misbehaving. Generic -- works for any guest.
  - Example: `python3 anyvm.py --os tribblix --tcg`
  - Note (Windows): WHPX acceleration is enabled automatically when the Windows Hypervisor Platform is running (checked at startup via `WHvGetCapability`), so `--whpx` is no longer needed; pass `--tcg` to opt out. Under WHPX anyvm also picks a vendor-matched named CPU model (newest EPYC / Xeon model your QEMU ships) instead of `-cpu host`, because QEMU's WHPX `-cpu host` / `-cpu max` path can hang on recent host CPUs. The guest still sees the real host CPU features -- under WHPX the guest CPUID comes from Hyper-V, not from the model -- so nothing is lost. Override with `--cpu-type`. Safety nets: if QEMU aborts mid-boot under auto-enabled WHPX (some guests hit instructions the WHPX emulator cannot decode), anyvm automatically relaunches the VM under TCG; GhostBSD is known to hit this and skips WHPX entirely (its boot aborts with "failed to decode instruction f 10"). An explicit `--whpx` disables both fallbacks.
  - Historical note: older `tribblix` releases froze a CPU-vendor-specific `libc_hwcap` variant into `/lib/libc.so.1` at build time, which crash-looped (`init` killed by `SIGKILL`) when run under KVM on the other vendor's CPU; anyvm used to auto-fall-back to TCG on Intel hosts to dodge it. Since `v2.0.3` (tribblix-builder's `finalizeImage` hook) the release ships the generic, capability-neutral libc that boots under KVM on both Intel and AMD and re-optimizes per-CPU at first boot, so no fallback is needed. Use `--tcg` only if you must run a pre-`v2.0.3` image on a mismatched CPU.



### Data directory

- `--data-dir <dir>`: Directory used to store images and caches (default: `./output`).
  - Example: `python3 anyvm.py --os freebsd --data-dir output`

### Run a command inside the VM

- `-- <cmd...>`: Everything after `--` is passed through to the final `ssh` invocation and executed inside the VM.
  - Examples:
    - `python3 anyvm.py --os freebsd -- uname -a`
    - `python3 anyvm.py --os freebsd -- sh -lc "id; uname -a"`
  - **anyvm exits with the guest command's status**, so it fails a shell script
    or a CI step exactly the way running the command locally would. Every other
    path exits 0: `--detach`, `--console`, and an interactive session with no
    `--` command are not command failures.
  - Quoting is the guest shell's, not anyvm's. As with plain `ssh`, the
    arguments are joined with spaces and re-parsed on the far side, so
    `-- sh -c 'exit 42'` arrives as `sh -c exit 42` and exits 0. Wrap the whole
    snippet in one argument -- `-- "sh -c 'exit 42'"` -- or use `sh -lc "..."`
    as in the examples above.
  - The five guests reached over telnet rather than ssh (Plan 9, ReactOS,
    LiberNT, RISC OS, Redox) have no exit-status channel in that protocol,
    so anyvm chains a completion marker onto the command. Plan 9, ReactOS,
    LiberNT and Redox report `0` when it succeeded and `1` when it failed
    (pass/fail only, not the command's own number); RISC OS always reports
    `0`, because its agent cannot express a status. On every one of them,
    `124` means the command did not finish within `--exec-timeout-sec` and
    `255` means the telnet session itself failed.

### Headless / service use

These options let a service manager (systemd, balena, a container supervisor)
run anyvm with no listener it did not ask for, no download, and a predictable
shutdown. Each one is independent, and none changes anything unless you pass
it. Add `--vnc off` to drop the VNC server and its web console as well.

```
python3 anyvm.py --os alpine --qcow2 /data/alpine.qcow2 --qcow2-sha256 <hex> \
  --require-accel --loopback-only --ssh-port off --serial off --vnc off \
  --mon unix:/run/vm/hmp.sock --qmp /run/vm/qmp.sock --seed /data/seed.iso \
  -p 8080:80 --supervise --shutdown-timeout-sec 60 --status-file /run/vm/status.json
```

- `--qcow2-sha256 <hex>` / `--qcow2-sha512 <hex>` / `--qcow2-size <bytes>`: Verify the `--qcow2` image before anything else runs; a mismatch stops anyvm with an error. They require `--qcow2`.
  - The check reads the file by its path and QEMU opens that path again later, so keep the image where nothing can replace it in between.

- `--ssh-port off`: No control channel. anyvm adds no SSH forward, downloads no host or private key, writes nothing under `~/.ssh`, does not wait for the guest to boot, and syncs no folders. It returns once QEMU has started, or stays to supervise it with `--supervise`.
  - Conflicts with `-v`, `-- <cmd>`, `--sync` (other than `no`), `--sync-time` (other than `off`), `--dns-server`, `--accept-vm-ssh`, `--ssh-name`, `--host-ssh-port` and `--attach`.

- `--serial off`: No TCP serial listener. The serial console is written to `<vm>.serial.log` in the VM's data directory instead. Conflicts with `--vnc console` and `--console`.

- `--mon off`: No HMP monitor (`-monitor none`). `--mon unix:<path>`: the HMP monitor on a Unix socket instead of a TCP port.

- `--qmp <path>`: QMP on a Unix socket, for the caller: anyvm never connects to it.
  - This socket and a `--mon unix:` socket are both created under umask `077`, so only the owner can connect. The parent directory must exist. A stale socket left at the path is replaced; one that a running process still answers on is an error. Unix sockets are not available on Windows.

- `--loopback-only`: Bind every host listener (port forwards, SSH, the VNC web console) to `127.0.0.1` only. By default anyvm also listens on the host's private LAN addresses. It also keeps the automatic remote VNC tunnel (the default on a host without a browser) off. Conflicts with `--public`, `--public-vnc`, `--public-ssh` and `--remote-vnc`.

- `--require-accel`: Refuse to run under TCG. anyvm exits with an error when no hardware accelerator (KVM, HVF, WHPX) is usable or when the guest always runs under TCG (riscv64, sparc64, armv7, loongarch64, powerpc, alpha, or a guest this host can only emulate, such as aarch64 on x86_64), and it does not retry under TCG when WHPX fails. Conflicts with `--tcg`.

- `--seed <file>`: Attach a file as a read-only raw disk on the same bus as the root disk, typically a cloud-init NoCloud seed ISO labelled `cidata` that holds `user-data` and `meta-data`. The guest has to look for it itself; images that run cloud-init do. Nothing from the host environment is passed in. Not supported for RISC OS (armv7).
  - Example: `xorriso -as mkisofs -o seed.iso -V cidata -J -r seed/`, then `python3 anyvm.py --os alpine --seed seed.iso`

- `--supervise`: Stay in the foreground for the VM's whole life. On SIGTERM, SIGINT or SIGHUP anyvm sends an ACPI power-off through the QEMU monitor, waits up to `--shutdown-timeout-sec <n>` seconds (default `90`), then kills QEMU. A second signal kills it at once, and so does a guest that boots with ACPI off.
  - QEMU runs in its own process group, so a terminal's Ctrl-C reaches anyvm first. QEMU's output goes to `<vm>.qemu.log`.
  - Exit status: `0` when the guest powered off cleanly, `124` when QEMU had to be killed, and QEMU's own exit code when it stopped by itself once the guest was up. A failure before that, QEMU exiting during boot included, exits `1`.
  - Conflicts with `--detach`, `--console`, `-- <cmd>`, `--attach` and `--mon off`.

- `--status-file <path>`: Write the VM's lifecycle to this file as JSON, replaced atomically on every change.
  - `state`: `starting`, `booting`, `running`, `stopping`, `stopped` (or `failed`). `stop_reason`: `clean`, `forced`, `qemu-exit` or `error`. `accel`: the accelerator actually in use, `tcg` included.
  - Other fields: `schema` (`1`), `anyvm_pid`, `qemu_pid`, `os`, `release`, `arch`, `ssh_port`, `serial_tcp`, `serial_log`, `monitor`, `qmp`, `forwards`, `supervised`, `exit_code`, `updated` (UTC).
  - The first record is written as soon as the arguments are checked, so a stale record from an earlier run never survives a failed start; a failed run ends with `failed`. Only `--supervise` keeps the file current until the VM stops; without it the last write is the one made before anyvm exits.
  - Conflicts with `--attach`, which starts no VM of its own.

- `--download-only`: Download and unpack the image and its key files, then exit. Needs no QEMU, so it can run while QEMU is still being installed; a start with the same `--data-dir` and `--cache-dir` uses what it downloaded.
  - Example: `python3 anyvm.py --os freebsd --release 15.1 --download-only`
- `--dry-run`: Print the QEMU command line as JSON (`{"qemu": [...]}`) on the last line of standard output and exit without starting the VM (it may still run `qemu-system-* --version` probes). It uses only local files (the `--qcow2` image, or one already extracted under `--data-dir` or `--cache-dir`), creates no files and downloads nothing.
  - Example: `python3 anyvm.py --os alpine --qcow2 /data/alpine.qcow2 --dry-run`









