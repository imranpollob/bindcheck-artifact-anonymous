# Selection rule for the scanned applications (paper, Section 6.3)

The rule was fixed before the first scan. No application was added or removed after its scan result was known.

## Excluded (sets A, B and C2)
An application of sets A, B or C2 is excluded if it, its owner, its fork root, or its name belongs to a family that the
study or the benchmarks of this paper use (so that these applications are outside the data of the paper), or if it is a
fork, derivative or integration module of such a family's code. Set C1 instead consists of applications of the study by
design: 14 of its 17 applications share a family with the development set and 2 with the 17-case benchmark, all scanned
at other commits than the benchmark snapshots. Merely calling a third-party verifier or zkVM as a dependency
does not exclude an application.

## Set A and B: the 16 applications
* **B:** from the inventory of GitHub repositories (`bindcheck/inventory`, run over search results for circuit, verifier and
  consumer code), keep repositories with circuit, verifier and consumer paths, that are not forks, not archived, have at
  least five stars, and are not excluded. Rank by stars. Drop collections of unrelated examples or specifications.
  Walk down the ranking and keep the first 15 that pass the prefilter below. The pinned commit is the one recorded by the
  inventory.
* **A:** one application at the commit a published audit reviewed. Public audit reports qualify when they name a public
  repository and the exact audited commit (40 hexadecimal characters, or an abbreviated hash that the report ties to the
  named repository). Reports that give only fix commits, a source archive or no commit are dropped. The audited
  (initial) commit is used. One application qualified.
* **Prefilter (no model):** after fetching the commit, search the Solidity files (without tests, mocks and scripts) for
  verifier calls (`verifyProof(`, `.verify*(`, `IVerifier`, `ISP1Verifier`, `IRiscZeroVerifier`, `verifier.<fn>(` and similar).
  Keep the application if, in some state-changing consumer function, the verifier call or its result guards a state write,
  mint, burn or transfer. Read the enclosing function. Otherwise drop it with the reason recorded.
* **Scanned code:** the directories that hold the circuit, verifier and consumer paths, without documentation, front ends
  and dependencies and without any directory that holds the repository's own audit reports.
* **Run:** one BindCheck run per application with the default configuration.

## Set C: 32 audited applications
* **C1:** the current code (default branch at scan time) of 17 applications of the study, all of which passed at least one
  professional audit; applications without a state-changing consumer of a proof (by the same prefilter) are dropped.
* **C2:** from the inventory, applications classified as audited production code with a consumer path, not forks, not
  archived, not in C1, not excluded. Rank first applications with circuit or zkVM guest code, then by stars. Keep the first 15
  that pass the prefilter.

## Confirmation
A finding counts as a confirmed flaw only if manual analysis of the code yields a concrete call sequence by which an
adversary within the threat model triggers it. The confirmed flaws are summarized at table level in `table5.csv`.
The applications A to F are deliberately not mapped to repositories: the flaws are reported to the owners separately.
