# SPDX-License-Identifier: Apache-2.0
"""Install Billet's license and the third-party notices for a Linux target."""

import argparse
import json
from pathlib import Path
import subprocess


def dependencies(target):
    """Resolve the production graph independently of cargo-about."""
    tree = subprocess.check_output([
        "cargo", "tree", "--frozen", "--target", target, "--color", "never",
        "--prefix", "none", "--edges", "normal,build", "--format", "{p}",
    ], text=True)
    # Cargo prints the name and vVERSION before paths and duplicate markers.
    packages = set()
    for line in tree.splitlines():
        name, version, *_ = line.split()
        if name != "billet":
            packages.add((name, version.removeprefix("v")))
    return packages


def contents(path):
    data = path.read_bytes()
    if not data.strip():
        raise ValueError(f"empty notice {path}")
    return data


def crate_files(report, expected):
    """Match every license to upstream text, including multi-license grants."""
    files = {}
    covered = set()
    for grant in report["licenses"]:
        # In offline mode cargo-about can substitute generic SPDX text.
        # These templates may omit the copyright holder.
        if not grant["source_path"]:
            raise ValueError(f"no source file for {grant['id']}")
        text = contents(Path(grant["source_path"]))
        if text != grant["text"].encode():
            raise ValueError(f"license text differs from {grant['source_path']}")
        for use in grant["used_by"]:
            package = use["crate"]
            name, version = package["name"], package["version"]
            covered.add((name, version))
            files[f"crates/{name}-{version}/{grant['id']}.txt"] = text

    if not expected or expected != covered:
        raise ValueError(f"license coverage differs from Cargo: {sorted(expected ^ covered)}")

    for entry in report["crates"]:
        package = entry["package"]
        directory = f"crates/{package['name']}-{package['version']}"
        if "Unicode-3.0" in entry["license"] and f"{directory}/Unicode-3.0.txt" not in files:
            raise ValueError(f"missing Unicode terms for {directory}")
        for path in Path(package["manifest_path"]).parent.iterdir():
            if path.name.upper().startswith(("COPYRIGHT", "COPYING", "NOTICE")):
                files[f"{directory}/{path.name}"] = contents(path)
    return files


def install(target, musl, destination):
    report = json.loads(subprocess.check_output([
        "cargo-about", "generate", "--target", target, "--format", "json", "--frozen", "--fail",
    ]))
    files = crate_files(report, dependencies(target))
    files["LICENSE"] = contents(Path("LICENSE"))
    files["musl/COPYRIGHT"] = contents(musl)
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    rust = Path(sysroot) / "share/doc/rust"
    files["rust/COPYRIGHT-library.html"] = contents(rust / "COPYRIGHT-library.html")
    for license_file in (rust / "licenses").glob("*.txt"):
        files[f"rust/licenses/{license_file.name}"] = contents(license_file)
    for required in ("Apache-2.0", "MIT", "LLVM-exception", "Unicode-3.0"):
        if f"rust/licenses/{required}.txt" not in files:
            raise ValueError(f"missing Rust license {required}")

    compiler = subprocess.check_output(["rustc", "--version"], text=True).strip()
    index = [
        f"Billet for {target} (Apache-2.0, see LICENSE)",
        f"Rust standard library ({compiler}) — rust/COPYRIGHT-library.html",
        "musl — musl/COPYRIGHT", "",
        "Cargo dependencies, including build dependencies and procedural macros",
        "Each directory under crates/ contains the applicable terms.", "",
    ]
    for entry in report["crates"]:
        package = entry["package"]
        index.append(f"{package['name']}-{package['version']}  {entry['license']}")
    files["index.txt"] = ("\n".join(index) + "\n").encode()

    destination.mkdir()
    for relative, data in files.items():
        output = destination / relative
        output.parent.mkdir(exist_ok=True, parents=True)
        output.write_bytes(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target")
    parser.add_argument("musl", type=Path, help="COPYRIGHT from the linked musl source")
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    install(args.target, args.musl, args.destination)
