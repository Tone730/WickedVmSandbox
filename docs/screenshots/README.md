# Screenshots

Hand-generated screenshots of sandbox-lab's HTML surfaces, captured
from real `lab.py dashboard` / `lab.py triage --html` output against
synthetic-but-realistic sample data. Used in the top of
[../../README.md](../../README.md) so first-time visitors see what the
tool actually looks like before they decide to install it.

| File | What |
|---|---|
| `dashboard.png` | Output of `lab.py dashboard` with 4 lab VMs, 42-event audit history, and the full overview panel. The flagged `SL-testing-loose` VM shows the inline isolation concerns. |
| `triage-report.png` | Output of `lab.py triage --html --all-scanners` against a hand-rolled fake malicious PE (packed with UPX markers, 47/65 VT engines, known MalwareBazaar signature) — shows the full hero score ring, scanner cards, YARA matches, PE section table, and indicators list. |

Regeneration: the synthetic data lives in short inline scripts and is
checked in to [the maintainer's notes](../ROADMAP.md) for repeatability.
These are static PNGs; the HTML pages themselves are produced live by
`lab.py` and look exactly like this.
