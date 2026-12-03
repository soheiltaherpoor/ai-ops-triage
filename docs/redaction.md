# What gets redacted

Replacements read `[REDACTED:<rule>]`. The same text always redacts to the same output (running it twice changes nothing), so a result can be compared between runs.

| Rule | Matches | Notes |
| --- | --- | --- |
| `private-key` | PEM private key blocks | Whole block, including the body. |
| `url-credentials` | `scheme://user:password@host` | The user and password; the host stays. |
| `github-token` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_` tokens | |
| `gitlab-token` | `glpat-` tokens | |
| `slack-token` | `xoxb-`, `xoxa-`, `xoxp-`, `xoxr-`, `xoxs-` tokens | |
| `aws-access-key` | `AKIA`, `ASIA` and related access key ids | The matching secret key has no shape; it is caught by `secret-value` or `high-entropy`. |
| `payment-key` | `sk_live_`, `rk_live_`, `pk_live_` keys | |
| `telegram-bot-token` | `<digits>:<35 chars>` | |
| `jwt` | Three-part `eyJ...` tokens | |
| `auth-header` | `Authorization:` and `Bearer` values | |
| `secret-value` | `key=value` or `key: value` where the key contains a secret word | Secret words: password, passwd, passphrase, pwd, secret, token, api key, access key, private key, credential, cookie, session id, `*_auth`. Boring values (`true`, `none`, `0`) and numeric counters (`tokens_per_second=12`) are kept. |
| `email` | Email addresses | `git@host` style SSH users are kept. |
| `card-number` | 16-digit numbers that pass the Luhn check | Plain or separated by spaces or dashes. |
| `high-entropy` | Strings of 32 or more characters with lower case, upper case and digits and Shannon entropy of at least 4.3 bits per character | Catches random tokens with no name. Misses hex-only secrets on purpose (see below). |
| `ip-address` | IPv4 and IPv6 addresses | Only with `--ips pseudonymize` (default for remote endpoints). Each address becomes a stable `ip-N` so patterns stay readable; loopback and `0.0.0.0` are kept. |

## What it does not catch

- Secrets with no shape and no key name next to them, for example a bare short password on its own line.
- Hex-only secrets (such as 40-character hex tokens): they look exactly like commit hashes and container ids, which are far more common in logs.
- Host names, user names, customer names and any business data.
- Anything in an encoding the rules do not read (base64 of a whole config, for instance).

The evaluation set plants one example of each shape listed above and fails if any reaches a prompt or an answer. It cannot tell you about a shape that is not in the list.
