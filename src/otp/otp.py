import datetime
import threading
from io import StringIO

import pyotp
from errbot import BotPlugin, botcmd, cmdfilter
from qrcode import QRCode

# People have to enter an OTP once a day.
OTP_EXPIRATION = datetime.timedelta(days=1)

# If a user fails 10 times at OTP'ing, burn their secret.
OTP_MAX_NB_FAILS = 10
BEGINNING_OF_TIMES = datetime.datetime(year=datetime.MINYEAR, month=1, day=1, tzinfo=datetime.UTC)


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


def ident(msg) -> str:
    """Retrieve the relevant identity for OTP from the given message."""
    # If the identity requires a special field to be used for ACL.
    return msg.frm.aclattr if hasattr(msg.frm, "aclattr") else msg.frm.person


def makeQRCode(data: str, mode: str) -> str:
    """Make a graphical representation of a QR code in Unicode."""
    sio = StringIO()
    qr_code = QRCode()
    qr_code.add_data(data)
    qr_code.print_ascii(out=sio, invert=mode == "text")
    return "\n".join(line.lstrip() for line in sio.getvalue().split("\n"))


def makeQRCodeMessage(data: str, mode: str) -> str:
    """Make a chat message with a QR code in it."""
    return f"```\n{makeQRCode(data, mode)}\n```\ncontent: {data}"


class OTP(BotPlugin):
    """This implements One Time Passwords for Errbot."""

    def __init__(self, bot, name=None):
        super().__init__(bot, name)
        self.backlog = []  # Backlog of commands awaiting OTP verification.
        self.lock = threading.Lock()  # Protects storage.
        self.bl_lock = threading.Lock()  # Protects backlog.

    def activate(self):
        super().activate()
        if "cmds" not in self:
            self["cmds"] = set()
        if "secrets" not in self:
            self["secrets"] = {}

    @botcmd(admin_only=True)
    def otp_zapall(self, msg, args):
        """DANGER: Removes all the OTP entries."""
        with self.lock:
            self["cmds"] = set()
            self["secrets"] = {}
        with self.bl_lock:
            self.backlog.clear()
        return "Removed all OTP commands and secrets."

    @botcmd(admin_only=True)
    def otp_addcmd(self, msg, args):
        """Flag a command as OTP only."""
        cmd = args.strip()
        if not cmd:
            return "Usage: !otp addcmd <command_name>"
        with self.lock:
            with self.mutable("cmds") as cmds:
                cmds.add(cmd)
        return f"Added '{cmd}' to OTP only commands."

    @botcmd(admin_only=True)
    def otp_delcmd(self, msg, args):
        """Authorize a command with no OTP (reverse of otp_addcmd)."""
        cmd = args.strip()
        if not cmd:
            return "Usage: !otp delcmd <command_name>"
        with self.lock:
            with self.mutable("cmds") as cmds:
                if cmd not in cmds:
                    return f"{cmd} is not in the list of OTPed commands."
                cmds.remove(cmd)
        return f"Removed '{cmd}' from OTP only commands."

    @botcmd(admin_only=True)
    def otp_cmds(self, msg, args):
        """List the current commands requiring OTPs."""
        with self.lock:
            cmds = sorted(self["cmds"])
        return "Commands with mandatory OTP:\n" + "\n".join(cmds)

    @botcmd(admin_only=True)
    def otp_secret(self, msg, args):
        """Send a new secret to somebody."""
        target = args.strip()
        if not target:
            return "Usage: !otp secret <user>"
        new_secret = pyotp.random_base32()
        with self.lock:
            with self.mutable("secrets") as secrets:
                secrets[target] = (new_secret, 0, BEGINNING_OF_TIMES)
        totp = pyotp.TOTP(new_secret)
        url = totp.provisioning_uri(name=target, issuer_name="Errbot")
        self.send(self.build_identifier(target), makeQRCodeMessage(url, self._bot.mode))
        return f"New secret set for {target} and message sent."

    @botcmd(admin_only=True)
    def otp_reset(self, msg, args):
        """Reset the secret of somebody."""
        return self.otp_secret(msg, args)

    def callback_message(self, msg):
        """Check direct messages for an OTP confirming a pending command."""
        if msg.is_group:
            return

        otp = msg.body.strip()
        if len(otp) != 6 or not otp.isdigit():
            return

        self.log.info("Received what looks like an OTP.")
        idd = ident(msg)
        with self.lock:
            secrets = self["secrets"]
            if idd not in secrets:
                self.log.info("User %s has no OTP secret, ignoring.", idd)
                return
            secret, attempts, lastotp = secrets[idd]

        totp = pyotp.TOTP(secret)
        if totp.verify(otp):
            with self.lock:
                with self.mutable("secrets") as secrets:
                    secret, _, _ = secrets[idd]
                    secrets[idd] = (secret, 0, _utc_now())
            self.send(msg.frm, "OTP verified OK.")

            with self.bl_lock:
                pending = []
                new_backlog = []
                for entry in self.backlog:
                    bl_idd, bl_msg, bl_cmd, bl_args = entry
                    if idd == bl_idd:
                        pending.append(entry)
                    else:
                        new_backlog.append(entry)
                self.backlog = new_backlog

            for bl_idd, bl_msg, bl_cmd, bl_args in pending:
                self.log.info("User %s: processing %s from the OTP backlog.", bl_idd, bl_cmd)
                self._bot._process_command(bl_msg, bl_cmd, bl_args, None)
            return

        attempts += 1
        revoked = attempts >= OTP_MAX_NB_FAILS
        with self.lock:
            with self.mutable("secrets") as secrets:
                if revoked:
                    secrets.pop(idd, None)
                else:
                    secrets[idd] = (secret, attempts, lastotp)

        if revoked:
            with self.bl_lock:
                self.backlog = [entry for entry in self.backlog if entry[0] != idd]
            self.send(
                msg.frm,
                "Too many failed OTP attempts. Your OTP secret has been revoked; contact your administrator.",
            )
        else:
            self.send(msg.frm, "Invalid OTP.")

    @cmdfilter
    def otpfilter(self, msg, cmd, args, dry_run):
        """Filter commands that require OTP verification."""
        if dry_run:
            return msg, cmd, args

        self.log.info("You are trying to call %s with %s", cmd, args)
        with self.lock:
            if cmd in self["cmds"]:
                self.log.info("This command is protected by OTP.")
                idd = ident(msg)
                secrets = self["secrets"]
                if idd not in secrets:
                    self.send(
                        msg.frm,
                        "You need to contact your administrator to get an OTP token for those commands.",
                    )
                    return None, None, None
                _, _, lastotp = secrets[idd]
                if lastotp.tzinfo is None:
                    lastotp = lastotp.replace(tzinfo=datetime.UTC)
                if _utc_now() - lastotp > OTP_EXPIRATION:
                    self.log.info("%s never OTP'ed or has an expired token.", idd)
                    self.send(
                        msg.frm,
                        "OTP expired, send an OTP directly to the bot to unlock this command.",
                    )
                    with self.bl_lock:
                        self.backlog.append((idd, msg, cmd, args))
                    return None, None, None
                self.log.info("OTP ok, allows the command.")
        return msg, cmd, args
