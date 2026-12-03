# Study (Section 4)

* `data/labels.csv`: the 255 findings: report (auditor, project, title, date, URL), severity, whether the finding is a binding
  flaw, whether it is a soundness bug inside a proof system (`proof_system_soundness`, the *adjacent* findings), `core`
  (binding and not adjacent), pattern (P1 to P5; the two findings that matched no pattern description are placed by the ordered
  procedure), effect, unbound value, intended policy, the code layer a reviewer must read (`layer`; `layer_if_fix_counts`
  when every fix that adds a value to the statement counts as cross-layer), and the fix class of each binding flaw.
* `data/reports_in_scope.csv`, `funnel.csv`, `funnel_sources.csv`, `completeness_check.csv`: the collection funnel.
* `data/incidents.csv`, `incident_sources.csv`: the 50 ZK incidents and the sources searched. All entries come from public
  sources; explorer links to individual transactions are omitted.
* `data/forgeable_keys.csv`: counts only (families with a parsed key, keys with gamma = delta, deployed verifiers); no
  repository names and no addresses.
* `analysis.py`: recomputes every number of Section 4 and checks the figure data; `figure5.tex` is the source of Figure 5
  (standalone TikZ; `figstyle.tex` is its style).
