# Password Strength Analyzer

A modular, well-tested Python tool that analyzes password strength using entropy, pattern detection, dictionary matching, and realistic crack-time estimation — with a colorized CLI and a clean, testable architecture.

> Built as a portfolio project to demonstrate applied cybersecurity concepts and clean software engineering practices, not as a production authentication system.

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Tests](https://img.shields.io/badge/tests-53%20passing-brightgreen)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

---

## Why this project exists

Most "password strength" indicators (the colored bar under a signup form) rely on a single shallow heuristic — length, or "contains a symbol" — which is easily fooled. `Password1!` satisfies almost every naive rule and is still one of the first passwords a real attacker's cracking tool would try.

This analyzer instead combines **multiple independent security signals**, mirroring how real-world tools (like Dropbox's `zxcvbn`) approach the problem:

| Feature | Why it matters |
|---|---|
| **Entropy calculation** | Standard mathematical measure of brute-force search space, in bits |
| **Character composition detection** | Drives entropy's character pool size calculation |
| **Repeated pattern detection** | Catches runs like `"aaaa"` that inflate apparent length without real security |
| **Sequential pattern detection** | Catches keyboard/alphabet walks like `"abcd"`, `"1234"` that entropy alone can't see |
| **Dictionary word detection** | Catches the single most exploited real-world weakness — known/common passwords |
| **Crack time estimation** | Translates abstract entropy into an intuitive, scenario-based time estimate |
| **0–100 strength score** | Combines every signal above into one actionable number |
| **Improvement suggestions** | Turns the score into specific, actionable advice |
| **Colorized CLI** | Human-friendly presentation layer, cross-platform (Windows-safe via `colorama`) |

---

## Architecture

The project follows a clean, layered architecture: pure analysis logic is fully decoupled from I/O and presentation, so every core function is independently unit tested.

```
src/password_analyzer/
├── models.py             # Shared dataclasses (typed contracts between modules)
├── entropy.py             # Character composition detection + entropy math
├── pattern_detection.py   # Repeated / sequential pattern detection
├── dictionary_check.py    # Common/weak password detection
├── crack_time.py          # Brute-force crack time estimation
├── scoring.py              # Combines entropy + findings into a 0-100 score
├── suggestions.py         # Generates human-readable improvement advice
└── cli.py                  # Orchestrates the pipeline + colorized presentation
```

**Pipeline flow:**

```
password
   │
   ▼
detect_character_composition ──► calculate_entropy_bits
   │
   ▼
detect_repeated_characters + detect_sequential_characters + detect_dictionary_words
   │
   ▼
calculate_score  ──►  estimate_crack_time  ──►  generate_suggestions
   │
   ▼
AnalysisReport (typed result object)
   │
   ▼
render_report (colorized CLI output)
```

Every function above the final CLI layer is a **pure function**: same input always produces the same output, no printing, no global state. This is what makes the project fully unit-testable and easy to reason about.

---

## Installation (Windows / VS Code)

1. Clone or download this repository and open the folder in VS Code.
2. Create and activate a virtual environment:
   ```powershell
   python -m venv venv
   venv\Scripts\activate
   ```
3. Install the package and its dependencies:
   ```powershell
   pip install -e .
   pip install -r requirements-dev.txt
   ```

## Usage

Run the CLI:
```powershell
password-analyzer
```

You'll be prompted to enter a password (input is hidden — it will not echo to the terminal or appear in shell history, via Python's `getpass` module). Example output:

```
Password Strength Report
Score: 79/100 (Moderate)
Entropy: 72.1 bits
Estimated crack time: centuries (effectively uncrackable)

Suggestions:
  - Use at least 12 characters for stronger protection.
```

Alternatively, without installing the console script:
```powershell
python -m password_analyzer.cli
```

---

## Testing

The project has **53 unit tests** covering every analysis module. Run them with:

```powershell
pytest tests\ -v
```

**Testing philosophy:** every pure function (entropy math, pattern detection, scoring, etc.) is directly unit tested with edge cases (empty input, boundary values, overflow). The two I/O-bound functions in `cli.py` (`render_report`, `main`) are intentionally *not* unit tested with brittle output-string assertions — they're thin presentation glue, verified instead through manual/smoke testing during development. This mirrors standard practice: test logic thoroughly, keep I/O boundaries thin enough that they don't need heavy testing.

---

## Key Design Decisions

A few decisions worth calling out, since they reflect real security/engineering tradeoffs rather than arbitrary choices:

- **Worst-case entropy formula** (`length × log2(pool_size)`): assumes an attacker doesn't know which character classes were excluded, matching standard brute-force threat modeling.
- **Dictionary matches are penalized heaviest** in scoring (`-35` vs. `-15` for patterns): reflects that known/common passwords are the most exploited real-world weakness, far more than structural patterns.
- **Named attack scenarios for crack time** (`online_rate_limited`, `offline_slow_hash`, `offline_fast_hash_gpu`, etc.) instead of one hardcoded guess rate: real crack time depends enormously on *how* a password is attacked and how it was hashed — a single number would be misleading.
- **Dependency injection for the wordlist**: `detect_dictionary_words()` takes the wordlist as a parameter rather than loading it internally, keeping the function pure, fast to test, and decoupled from the filesystem.
- **`getpass` instead of `input()` or a CLI flag** for password entry: avoids echoing the password on-screen and avoids it ever appearing in shell history or process listings.
- **Checkpoint-based score interpolation** instead of a single formula: easier to reason about, tune, and justify each reference point against a real password example.

---

## Known Limitations

Being upfront about these rather than hiding them:

- Entropy detection currently covers ASCII character classes only; Unicode/emoji passwords will understate their true entropy.
- The bundled `data/common_passwords.txt` is a small (~150-word) curated demo list, not a full breach corpus like `rockyou.txt`.
- Sequential detection is limited to ASCII code-point order; it does not currently recognize keyboard-adjacency patterns (e.g. `"qwerty"`).
- No leetspeak normalization (e.g. `"p4ssw0rd"` is not currently recognized as a variant of `"password"`).
- Crack-time month/year units use flat approximations (30-day months, 365-day years), not calendar-precise values.

## Future Improvements

- Integrate the Have I Been Pwned k-anonymity API as an optional, privacy-preserving real breach-data check
- Add keyboard-walk and leetspeak-aware dictionary matching
- Add a `--json` CLI output mode for machine-readable integration
- Make scoring weights and checkpoints configurable via a TOML config file
- Add property-based testing (`hypothesis`) to fuzz-test entropy and scoring invariants
- Add a GitHub Actions CI workflow to run `pytest`, `mypy`, and `flake8` on every push

---

## License

MIT License — see [LICENSE](LICENSE) for details.