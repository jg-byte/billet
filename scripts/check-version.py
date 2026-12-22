# SPDX-License-Identifier: Apache-2.0

"""Reject a package version that is not MAJOR.MINOR.PATCH or is lower than the base's."""

import re
import sys
import tomllib


def version(path):
    with open(path, "rb") as manifest:
        value = tomllib.load(manifest)["package"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value):
        raise SystemExit(f"Expected a stable MAJOR.MINOR.PATCH version, got {value}")
    return tuple(map(int, value.split(".")))


previous = version(sys.argv[1])
current = version("Cargo.toml")
if current < previous:
    raise SystemExit("Package version cannot decrease")
