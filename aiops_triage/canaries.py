"""Fake secrets for tests and the evaluation set.

Each value is assembled from fragments at run time, so no file in the
repository contains a complete token. That keeps secret scanners (including
GitHub push protection) quiet, and it proves the redaction works on the shape
of a secret rather than on a string it has seen before.
"""


def _build():
    private_key = "\n".join(
        [
            "-----BEGIN " + "RSA PRIVATE KEY-----",
            "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu",
            "KUpRKfFLfRYC9AIKjbJTWit+CqvjWYzvQwECAwEAAQJAIJLixBy2qpFoS4DSmoEm",
            "-----END " + "RSA PRIVATE KEY-----",
        ]
    )
    return {
        "aws_key": "AK" + "IA" + "Q7ZP4XM2" + "LKD9WTR3",
        "github_token": "gh" + "p_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
        "slack_token": "xo" + "xb-" + "123456789012-" + "abcdefghijKLMN",
        "telegram_token": "123456789" + ":" + "AAF" + "x9Qz2LmN8pRt4VwYb7CdEg1HjKs6UoPa",
        "payment_key": "sk" + "_live_" + "4eC39HqLyjWDarjtT1zdp7dc",
        "jwt": "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiJjYW5hcnkifQ" + "." + "c2lnbmF0dXJlLWNhbmFyeS12YWx1ZQ",
        "password": "Canary-Passw0rd-7f3k",
        "dsn_password": "Tr0ub4dor-canary9",
        "email": "canary.user@example.com",
        "card": "4111 1111 1111 1111",
        "random_token": "Zk3Qp9Lx2Vb7Nm4Rt8Yc1Wd6Hg5Js0Fa" + "Pq2Ew",
        "private_key": private_key,
        "ip": "203.0.113.77",
    }


CANARIES = _build()


def expand(text):
    """Replace ``{{name}}`` placeholders with the fake secret of that name."""
    for name, value in CANARIES.items():
        text = text.replace("{{%s}}" % name, value)
    return text
