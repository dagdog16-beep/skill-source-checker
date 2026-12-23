# Skill Source Checker — فاحص مصدر المهارة

Free skill by Dagdog Tools: check an agent skill **before** installing it.

Fake skills flood marketplaces with famous-looking names and manufactured install counts, and some order the agent to run a script at install time that steals passwords. This checker reads the skill first and reports, in plain language:

- install scripts and install-time execution (download-piped-to-shell in its variants, postinstall hooks…)
- suspicious hosts (raw IPv4/IPv6 addresses, shorteners, webhook/tunnel endpoints, unknown hosts, links whose visible name hides the real site before an @ sign)
- famous-name imitation ("claudde", "openai-official-free"…)
- credential-theft patterns (SSH keys, secret env files, browser cookies, wallets)
- hidden code, persistence, invisible hidden characters, prompt-injection lines in Arabic, English, French and Spanish
- zip extraction attacks (including Windows-style paths and symbolic links), oversized files whose tail cannot be checked, script-bearing SVG images

4 languages: Arabic, English, French, Spanish.

## Use
```
python3 check_skill.py <skill-folder|skill.zip> --lang ar
python3 check_skill.py --text "paste the skill text or URL here"
python3 check_skill.py <target> --json    # machine-readable report
python3 check_skill.py <target> --quiet   # verdict line only
```
100% local and offline. Nothing from the checked skill is executed, extracted, or downloaded. A URL is analysed as text only.

Exit code: `0` no red flags · `1` red flags found · `2` input error.

Note on self-scan: the checker's own source contains the pattern strings it searches for, so scanning this folder reports its own patterns. Add `--self` for that one case — it skips the checker's own pattern/test files. Never use `--self` on a third-party skill.

## Honest limit
A local text check. It runs nothing and contacts no network, so a well-hidden malicious skill can still pass, and an unknown host is a warning to review — not proof of malice. No danger signs is not a guarantee: install only from a source you trust.

Tests: `python3 tests/test_check_skill.py`.

## Want the full protection?
This free checker is the first look. For keeping your own skills safe and trusted:

- **Skill Vault** by Dagdog Tools — https://dagdog2.gumroad.com/l/skill-vault
- **Trust Badge** by Dagdog Tools — https://dagdog2.gumroad.com/l/trust-badge
