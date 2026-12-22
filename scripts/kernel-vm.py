#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run the kernel suites in an offline ARM64 QEMU guest with no host mounts."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TARGET = "aarch64-unknown-linux-musl"


def artifacts(*command):
    env = dict(os.environ, CARGO_PROFILE_DEV_DEBUG="0")
    env.setdefault("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER", "rust-lld")
    out = subprocess.check_output(
        ["cargo", *command, "--locked", "--offline", "--target", TARGET,
         "--message-format=json-render-diagnostics"], cwd=ROOT, env=env
    )
    for record in map(json.loads, out.splitlines()):
        if record.get("executable"):
            yield record["target"], Path(record["executable"]), record["profile"]["test"]


def initramfs(output, minimum):
    # Generate newc in memory so the host never needs privileges or a device node.
    entries = set()

    def add(path, mode, data=b"", major=0, minor=0):
        name = path.lstrip("/")
        if name in entries:
            return
        if "/" in name:
            add(name.rsplit("/", 1)[0], 0o40755)
        entries.add(name)
        encoded = os.fsencode(name) + b"\0"
        fields = (len(entries), mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(encoded), 0)
        output.write(b"070701" + b"".join(b"%08x" % v for v in fields) + encoded)
        output.write(b"\0" * (-output.tell() % 4))
        output.write(data)
        output.write(b"\0" * (-output.tell() % 4))

    add("dev/console", 0o20600, major=5, minor=1)
    add("minimum-abi", 0o100444, str(minimum).encode())
    for _, binary, _ in artifacts("build", "--example", "vm-init"):
        add("init", 0o100755, binary.read_bytes())
    suites = []
    for target, binary, test in artifacts("test", "--no-run", "--tests", "--lib"):
        if test and target["kind"] in (["lib"], ["test"]):
            name = "/tests/" + target["name"]
            suites.append(name)
        elif not test and target["kind"] == ["bin"]:
            # Cargo embeds the absolute binary path into its integration tests.
            name = str(binary)
        else:
            continue
        add(name, 0o100755, binary.read_bytes())
    if not {"tests/billet", "tests/ns", "tests/confine", "tests/landlock", "tests/chroot"} <= entries:
        raise RuntimeError("incomplete kernel test build")
    add("billet-vm-tests", 0o100444, "\n".join(sorted(suites)).encode())
    add("TRAILER!!!", 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, default=ROOT / "target/vm/Image")
    parser.add_argument("--min-abi", type=int, default=10)
    args = parser.parse_args()
    if not args.kernel.is_file():
        parser.error("provide --kernel with an uncompressed ARM64 Linux Image")
    with tempfile.NamedTemporaryFile() as ramdisk:
        initramfs(ramdisk, args.min_abi)
        ramdisk.flush()
        res = subprocess.run([
            "qemu-system-aarch64", "-machine", "virt", "-cpu", "max", "-accel", "tcg",
            "-m", "1024", "-smp", "2", "-nodefaults", "-nographic", "-no-reboot",
            "-nic", "none", "-serial", "stdio", "-kernel", str(args.kernel),
            "-initrd", ramdisk.name, "-append",
            "console=ttyAMA0 panic=1 rdinit=/init lsm=landlock quiet",
        ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
        print(res.stdout.decode(errors="replace"))
        if res.returncode != 0 or b"BILLET_VM_PASSED" not in res.stdout.splitlines():
            raise SystemExit("guest failed or exited before completing the tests")


if __name__ == "__main__":
    main()
