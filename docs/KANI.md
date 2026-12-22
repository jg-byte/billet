# Kani model checking

These are bounded checks of specific functions, not a verification of the whole
program. Kani checks the seccomp planner over the bounded inputs described below.
[Full CI](../.github/workflows/full.yml) runs the proofs every Monday,
on manual CI runs and before releases.

## Running the proofs

From the repository root, choose a full run or select a harness.

```sh
make kani
CONTAINER_ENGINE=docker make kani
./scripts/kani.sh --harness filter_groups_preserve_the_profile_s_meaning
```

The [runner](../scripts/kani.sh) defaults to Podman and one solver worker.
Set `KANI_JOBS` for more parallelism if memory permits. Set
`KANI_MEMORY_LIMIT` to cap the proof container's memory. A named registry
volume caches dependencies. To reuse a whole Cargo home instead, set
`CARGO_CACHE_VOLUME` to the volume name.

The compiler bundled with Kani 0.68 predates the crate's minimum Rust
version. The [image](../scripts/Containerfile.kani) builds a pinned upstream
Kani revision with its own nightly and extracts the matching CBMC tools
from a checksum-verified release. The runner mounts the project read-only,
fetches locked dependencies, then disables networking for verification.
The [result check](../scripts/kani-results.py) requires a complete, nonempty
run, a match for each requested filter, a successful result for each
selected harness and a witness for every `kani::cover!` goal. A timeout,
resource failure or failed loop unwinding check leaves the proof incomplete.

## What the harnesses check

Integer and boolean inputs are symbolic over their full types unless
restricted below. Rules in these proofs are data. No harness changes the
host's confinement settings.

Kani covers the seccomp planner, whose meaning-preservation claim ranges
over every profile of up to four rules. Properties over a few input classes
are checked by exhaustive unit tests instead: the stage pipeline over every
combination of requested and failing stages
([`exec_requires_all_requested_restrictions`](../src/tests.rs)), Landlock
ABI selection, rights, permission categories and attribute layout over every
version class ([landlock tests](../src/landlock/tests.rs),
[sys tests](../src/sys/tests.rs)), socket descriptor layout over every
socket count and kept-descriptor position ([sockets tests](../src/sockets/tests.rs)),
the chroot root check over every permission mode ([chroot tests](../src/chroot/tests.rs)),
and seccomp's `check` and `plan` over every profile of up to three rules
([filter tests](../src/seccomp/filter/tests.rs)).

| Harness | Property and scope |
|---|---|
| [`filter_groups_preserve_the_profile_s_meaning`](../src/seccomp/filter/proofs.rs) | For every profile of zero to four rules that `check` accepts, the combined decision of the groups selected by `filter_groups` agrees with the reference semantics. A permitted call always has a matching permitting rule. |

## Scope and limits

The pipeline test checks the ordering function called by
[`confine_compiled`](../src/lib.rs). Its inputs are already-selected layers.
The test substitutes observable success or failure for each operation.
It checks whether exec is attempted. It assumes each layer reports failures
accurately. Spec loading, the binding of concrete policies to these inputs,
the namespace supervisor and the kernel operations are outside that claim.

The seccomp proof uses at most four rules, three syscall numbers and five
payloads per action.
Argument matches are symbolic booleans. The planner proof evaluates the
groups and rules selected by the production planner, assuming the modeled
action precedence. Allocating the filter vectors and ordering them for
installation are outside this proof. [Unit tests](../src/seccomp/filter/tests.rs)
exercise those steps with larger reordered profiles and concrete arguments.
The default-deny check applies to profiles accepted by `check`. A caller
that constructs a `Resolved` profile directly must validate it before compiling.

These checks do not certify the entire executable. JSON decoding, syscall
tables, emitted BPF, syscall effects, kernel enforcement, filesystem races
and process scheduling remain outside the proofs. Run the
[Linux integration tests](../.github/CONTRIBUTING.md) for additional evidence
on the target kernel.
