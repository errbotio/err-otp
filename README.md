err-otp
=======

*This is a plugin for [errbot](https://errbot.io/)
that adds two-factor authentication (2FA) using Time-based One-Time Passwords (TOTP)
compatible with authenticator apps such as Google Authenticator and FreeOTP.*


Installation
------------

### Using Errbot's `!repos install`

Execute `!repos install errbotio/err-otp`.

Dependencies can be installed using `pip install -r requirements.txt` on the command line
or automatically by the bot by setting `AUTOINSTALL_DEPS = True` in your `config.py`.

### Using `pip` (entry point package)

```bash
pip install git+https://github.com/errbotio/err-otp.git
```

Errbot will automatically discover the plugin via the `errbot.plugins` entry point.


Usage
-----

Execute `!help OTP` to get an overview of available commands.

As a bot admin, flag commands that require OTP verification and provision a secret for each
authorized user. Provisioning sends a QR code to the user so they can scan it with an
authenticator app (such as Google Authenticator or FreeOTP).

When a user runs a protected command without a valid OTP session (sessions last 24 hours),
the bot holds the command in a backlog and prompts the user to send their 6-digit OTP code
via direct message. Once verified, the pending command executes automatically.

### Examples

```text
!otp addcmd echo
!otp cmds
!otp secret alice@example.com
!otp reset alice@example.com
!otp delcmd echo
!otp zapall
```


Testing & Development
---------------------

Requires Python 3.12 or newer.

1. Create a virtual environment and install the plugin with development dependencies:

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install ".[dev]"
   ```

2. Run the test suite:

   ```bash
   pytest -v
   ```

3. Run linting, import sorting, and formatting checks (or install the git pre-commit hook):

   ```bash
   ruff check .
   ruff format --check .
   ```

   To run checks automatically before every commit:

   ```bash
   pre-commit install
   pre-commit run --all-files
   ```
