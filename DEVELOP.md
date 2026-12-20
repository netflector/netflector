# Developing

Working on netflector itself: building from source, the test suites, the platform-gated code, and
what CI runs. For running the daemon, see the [README](README.md).

## Build

Prerequisites: a Rust toolchain. `rust-toolchain.toml` pins a specific stable release (bumped via
Renovate) with the `rustfmt` and `clippy` components, so with [`rustup`](https://rustup.rs) the right
toolchain (and any missing component) is installed on the first `cargo` invocation. The crate is
edition 2024 (Rust ≥ 1.85), with a 1.93 MSRV.

```sh
cargo build            # debug binary at target/debug/netflector
cargo build --release  # optimized binary at target/release/netflector
```

The release profile enables LTO, a single codegen unit, and symbol stripping for a small footprint
(the binary targets embedded ARM). The only crate dependencies are
`thiserror`, `serde`, `toml`, `log`, and `libc`; cargo fetches them. Beyond a C linker (Xcode command
line tools, `build-essential`, or the base system on FreeBSD) no system packages are needed.

### Docker build

The runtime image is a single static musl binary on `scratch`: no shell, no package manager. A bare
build produces a single-arch image for the host:

```sh
docker build -t netflector .
```

The Dockerfile's builder runs on the build host (no QEMU) and links the cross layers with LLVM's
`lld`, so a multi-arch image builds on one machine:

```sh
docker buildx build --platform linux/amd64,linux/arm64,linux/arm/v7,linux/arm/v5 -t netflector .
```

## Platform-gated code

The platform backends are `cfg(target_os)`-gated (rtnetlink/epoll/`AF_PACKET` on Linux,
`getifaddrs`/kqueue/BPF on macOS and FreeBSD), so the other OS's code isn't built on the host. To
exercise the Linux paths from a macOS/FreeBSD dev box, `./docker_test.sh` forwards to `cargo` inside a
`rust:slim` container:

```sh
./docker_test.sh test                                  # cargo test on Linux
./docker_test.sh clippy --all-targets -- -D warnings   # Linux lints
```

## Tests

```sh
cargo test                 # the unit suite
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo doc --no-deps --document-private-items   # the rustdoc intra-doc link gate
```

A subset of tests does privileged work (real packet capture, or binding a socket to an interface) and
needs the same privileges netflector itself does (see
[Runtime privileges](README.md#runtime-privileges)). Each probes for the privilege and self-skips
cleanly when it's missing, so a default `cargo test` run is green on an under-privileged box.
`NETFLECTOR_TEST_REQUIRE=capture,pair,...` turns the listed skips into failures; the CI lanes set
it to what each runner provides, and `src/test_support.rs` lists the names.

## End-to-end tests

The end-to-end suite drives the real data path: netflector straddles two isolated network segments
and the suite verifies traffic is reflected, multi-protocol. It runs on two backends. The default
`docker` backend uses bridge networks and containers; it's opt-in (it builds/runs containers and
creates temporary Docker networks):

```sh
python3 e2e/run.py                # build the image and run the full suite
python3 e2e/run.py --valgrind     # run the daemon under Valgrind memcheck
python3 e2e/run.py --case reflects_matching_magic_packet   # one case
```

`--valgrind` runs netflector under memcheck (the `runtime-valgrind` image: a glibc release binary
with debug symbols) and fails the run on any leak, leaked fd, or memcheck error. The runner builds
`netflector:e2e` by default, uses `python:3.13-alpine` for UDP-probe containers, can print netflector logs
with `--show-netflector-logs`, and leaves resources behind on failure with `--keep-on-failure`.

The `native` backend runs the same cases without Docker, as root: network namespaces + veth pairs on
Linux, vnet jails + epair(4) on FreeBSD (one namespace/jail per participant either way). Build the
binary first; the harness never runs cargo as root:

```sh
cargo build --release --locked
sudo python3 e2e/run.py --backend native --binary target/release/netflector
```

Where things live under `e2e/`: packet bytes and protocol constants in `fixtures.py`; the case
catalog in `cases/`, one module per protocol; how each case type runs in `harness/scenarios/`; the
setup, readiness wait, failure diagnostics and cleanup of one isolated environment in
`harness/environment.py`; the Docker, Linux netns and FreeBSD jail operations in
`harness/backends/`. The probe side, the socket and protocol operations that run inside the helper
containers, is `probes/` behind the `probe.py` command line.

```sh
python3 -m unittest discover -s e2e -p 'test_*.py'  # the harness's own unit tests
```

## CI

Every pull request runs one workflow, `ci.yml`. Its first job classifies the changed paths with
`ci/changed_areas.py`; the code lanes (`ci-code.yml`), the OPNsense and port pipelines and the
supply-chain audit run as reusable workflows behind that verdict, each skipped as one row when
its paths are untouched, and the required check `Success` needs all of them. A path no pipeline
claims runs the code lanes.

The code lanes run the unit suite on Ubuntu (amd64 and arm64, both glibc and the shipped static musl),
macOS, FreeBSD 14 and 15 (amd64 and arm64, cross-compiled on the runner and executed in QEMU VMs), and
the cross-compiled `linux/arm/v7` and `linux/arm/v5` builds whose suites run under QEMU, each in both
debug and release. `clippy` and the rustdoc link gate run per target. The e2e suite runs on the
Docker backend on amd64 and arm64 (plus a Valgrind memcheck job) and natively on linux amd64/arm64
(glibc and musl), armv7/armv5 (daemon under qemu-user), and FreeBSD amd64/arm64. The armv7 and armv5
images are covered by the native lanes rather than the Docker ones.

## Platform policy

`ci/platforms.toml` is the catalog: the shipped targets and their runners, the container
platforms, the FreeBSD majors and architectures, the static release baseline, and the OPNsense
series. `ci/platforms.py` renders it into the marked blocks of the workflows, which are checked in
so a matrix is reviewable where it runs:

```sh
python3 ci/platforms.py --write   # regenerate the marked blocks
python3 ci/platforms.py --check   # fail on drift, or on a pin file the catalog does not name
```

The two FreeBSD pin families are separate: `freebsd<major>.env` follows the newest point release
and selects the CI kernel and the release sysroot; `freebsd<major>-pkg.env` holds the major's oldest
supported release, whose userland stamps the daemon packages and which that major's OPNsense VMs
convert from. `ci/freebsd-pin.sh` refreshes the hashes. A major also has its Renovate manager and
rule in `renovate.json`; the package-base pin moves by hand when its release reaches EOL. A
retired OPNsense series only leaves the catalog; a retired major leaves it with both pins, and a
published tree the catalog does not name is outside the all-ABIs-published check.

`ci/freebsd-ci-setup.sh` installs QEMU, enables KVM where the runner has it, and launches the
selected VM; `ci/freebsd-cross-env.sh` prepares the sysroot and exports the target's linker and
runner for a cross-building lane. Both assume an Ubuntu GitHub runner; `ci/freebsd-vm.sh` is the
layer underneath.

## OPNsense plugin

The plugin lives in [opnsense/plugins](https://github.com/opnsense/plugins/tree/master/net/netflector),
and changes to it go there as pull requests. `ci/opnsense-plugin.env` pins the commit the OPNsense
pipeline builds it from. Bump it by hand, together with the fixtures the new plugin needs
(`ci/opnsense-gate-config.xml`, `ci/modelcheck.php`, `ci/opnsense-exercise.sh`). To run a plugin
change through CI before its upstream pull request, point the pin at a fork's commit on a branch; the
pipeline warns until it names opnsense/plugins again, and main only takes upstream commits.

The daemon publish gate installs the plugin OPNsense ships, not the pinned one, so a fixture check
for a field OPNsense has not shipped yet must run only where the installed plugin's model defines it.
