import datetime
import importlib.metadata
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pyotp
from errbot.backends.base import Message
from errbot.utils import entry_point_plugins, find_roots

from otp.otp import OTP_EXPIRATION, OTP_MAX_NB_FAILS, ident, makeQRCode, makeQRCodeMessage

pytest_plugins = ["errbot.backends.test"]


class TestPackaging:
    def test_entry_point_registered(self):
        eps = importlib.metadata.entry_points(group="errbot.plugins")
        names = [ep.name for ep in eps]
        assert "otp" in names

        ep = next(ep for ep in eps if ep.name == "otp")
        plugin_cls = ep.load()
        assert plugin_cls.__name__ == "OTP"

    def test_entry_point_discovers_plug_file(self):
        paths = entry_point_plugins("errbot.plugins")
        plug_files = [Path(p) / "otp.plug" for p in paths if (Path(p) / "otp.plug").exists()]
        assert plug_files, "Expected otp.plug to be discoverable via errbot.plugins entry point"

    def test_repo_root_discovers_plug_file(self):
        repo_root = Path(__file__).resolve().parent.parent
        roots = find_roots(str(repo_root))
        expected = str(repo_root / "src" / "otp")
        assert expected in roots


class TestHelpers:
    def test_ident_prefers_aclattr(self):
        msg = SimpleNamespace(frm=SimpleNamespace(aclattr="alice_acl", person="alice@example.com"))
        assert ident(msg) == "alice_acl"

    def test_ident_falls_back_to_person(self):
        msg = SimpleNamespace(frm=SimpleNamespace(person="bob@example.com"))
        assert ident(msg) == "bob@example.com"

    def test_make_qr_code_and_message(self):
        data = "otpauth://totp/Errbot:alice?secret=JBSWY3DPEHPK3PXP&issuer=Errbot"
        qr_text = makeQRCode(data, "text")
        qr_other = makeQRCode(data, "slack")
        assert qr_text.strip()
        assert qr_other.strip()
        assert qr_text != qr_other

        msg = makeQRCodeMessage(data, "text")
        assert msg.startswith("```\n")
        assert f"\n```\ncontent: {data}" in msg


class TestOTPPlugin:
    def _plugin(self, testbot):
        return testbot.bot.plugin_manager.plugins["OTP"]

    def test_plugin_loads_and_shows_in_status(self, testbot):
        testbot.push_message("!status plugins")
        assert "OTP" in testbot.pop_message()

    def test_add_list_and_delete_commands(self, testbot):
        testbot.push_message("!otp addcmd")
        assert "Usage: !otp addcmd" in testbot.pop_message()

        testbot.push_message("!otp addcmd echo")
        assert "Added 'echo' to OTP only commands." in testbot.pop_message()

        testbot.push_message("!otp addcmd about")
        assert "Added 'about' to OTP only commands." in testbot.pop_message()

        testbot.push_message("!otp cmds")
        response = testbot.pop_message()
        assert "Commands with mandatory OTP:\nabout\necho" == response

        testbot.push_message("!otp delcmd")
        assert "Usage: !otp delcmd" in testbot.pop_message()

        testbot.push_message("!otp delcmd nonexistent")
        assert "nonexistent is not in the list of OTPed commands." in testbot.pop_message()

        testbot.push_message("!otp delcmd echo")
        assert "Removed 'echo' from OTP only commands." in testbot.pop_message()

        testbot.push_message("!otp cmds")
        assert "Commands with mandatory OTP:\nabout" == testbot.pop_message()

    def test_secret_and_reset(self, testbot):
        plugin = self._plugin(testbot)

        testbot.push_message("!otp secret")
        assert "Usage: !otp secret" in testbot.pop_message()

        testbot.push_message("!otp secret gbin@localhost")
        qr_msg = testbot.pop_message()
        confirm_msg = testbot.pop_message()
        assert "otpauth://totp/" in qr_msg
        assert "Errbot" in qr_msg
        assert "New secret set for gbin@localhost and message sent." in confirm_msg
        first_secret = plugin["secrets"]["gbin@localhost"][0]

        testbot.push_message("!otp reset gbin@localhost")
        qr_msg2 = testbot.pop_message()
        confirm_msg2 = testbot.pop_message()
        assert "otpauth://totp/" in qr_msg2
        assert "New secret set for gbin@localhost and message sent." in confirm_msg2
        second_secret = plugin["secrets"]["gbin@localhost"][0]
        assert second_secret != first_secret

    def test_zapall_clears_state_and_backlog(self, testbot):
        plugin = self._plugin(testbot)

        testbot.push_message("!otp addcmd echo")
        testbot.pop_message()
        testbot.push_message("!otp secret gbin@localhost")
        testbot.pop_message()
        testbot.pop_message()
        testbot.push_message("!echo hello")
        testbot.pop_message()
        assert plugin.backlog

        testbot.push_message("!otp zapall")
        assert "Removed all OTP commands and secrets." in testbot.pop_message()
        assert plugin["cmds"] == set()
        assert plugin["secrets"] == {}
        assert plugin.backlog == []

    def test_filter_blocks_user_without_secret(self, testbot):
        plugin = self._plugin(testbot)
        testbot.push_message("!otp addcmd echo")
        testbot.pop_message()

        testbot.push_message("!echo hello")
        response = testbot.pop_message()
        assert "contact your administrator to get an OTP token" in response
        assert plugin.backlog == []

    def test_filter_queues_and_unlocks_on_valid_otp(self, testbot):
        plugin = self._plugin(testbot)
        testbot.push_message("!otp addcmd echo")
        testbot.pop_message()

        testbot.push_message("!otp secret gbin@localhost")
        testbot.pop_message()
        testbot.pop_message()
        secret = plugin["secrets"]["gbin@localhost"][0]

        # Command is blocked and queued when OTP is expired.
        testbot.push_message("!echo hello world")
        assert "OTP expired, send an OTP directly to the bot" in testbot.pop_message()
        assert len(plugin.backlog) == 1

        # Sending valid 6-digit OTP unlocks and executes the queued command.
        valid_code = pyotp.TOTP(secret).now()
        testbot.push_message(valid_code)
        assert "OTP verified OK." in testbot.pop_message()
        assert "hello world" in testbot.pop_message()
        assert plugin.backlog == []

        # Subsequent call within OTP_EXPIRATION succeeds directly.
        testbot.push_message("!echo second call")
        assert "second call" in testbot.pop_message()

    def test_leading_zero_otp_preserved(self, testbot):
        testbot.push_message("!otp addcmd echo")
        testbot.pop_message()
        testbot.push_message("!otp secret gbin@localhost")
        testbot.pop_message()
        testbot.pop_message()

        testbot.push_message("!echo zero test")
        testbot.pop_message()

        with patch.object(pyotp.TOTP, "verify", side_effect=lambda code: code == "012345") as mock_verify:
            testbot.push_message("012345")
            assert "OTP verified OK." in testbot.pop_message()
            assert "zero test" in testbot.pop_message()
            mock_verify.assert_called_once_with("012345")

    def test_backlog_preserves_other_users_entries(self, testbot):
        plugin = self._plugin(testbot)
        testbot.push_message("!otp addcmd echo")
        testbot.pop_message()
        testbot.push_message("!otp secret gbin@localhost")
        testbot.pop_message()
        testbot.pop_message()
        secret = plugin["secrets"]["gbin@localhost"][0]

        other_entry = ("alice@localhost", Message("echo hi"), "echo", "hi")
        plugin.backlog.append(other_entry)

        testbot.push_message("!echo for gbin")
        testbot.pop_message()
        assert len(plugin.backlog) == 2

        testbot.push_message(pyotp.TOTP(secret).now())
        assert "OTP verified OK." in testbot.pop_message()
        assert "for gbin" in testbot.pop_message()
        assert plugin.backlog == [other_entry]

    def test_filter_dry_run_does_not_block_or_queue(self, testbot):
        plugin = self._plugin(testbot)
        testbot.push_message("!otp addcmd echo")
        testbot.pop_message()

        testbot.push_message("!help echo")
        response = testbot.pop_message()
        assert "echo" in response
        assert plugin.backlog == []

    def test_callback_ignores_non_otp_and_groupchat_and_unknown_user(self, testbot):
        plugin = self._plugin(testbot)

        # User has no secret yet: 6-digit code should be ignored silently.
        testbot.push_message("123456")

        testbot.push_message("!otp secret gbin@localhost")
        testbot.pop_message()
        testbot.pop_message()

        # Non-6-digit messages should be ignored and not increment attempts.
        for body in ("hello", "42", "12345", "1234567", "abcdef"):
            testbot.push_message(body)
        assert plugin["secrets"]["gbin@localhost"][1] == 0

        # Group chat message with 6-digit OTP should be ignored without error.
        room = testbot.bot.query_room("testroom")
        occupant = testbot.bot.build_identifier("gbin@localhost")
        group_msg = Message(body="123456", frm=occupant, to=room)
        assert group_msg.is_group
        plugin.callback_message(group_msg)
        assert plugin["secrets"]["gbin@localhost"][1] == 0

    def test_invalid_otp_revokes_secret_after_max_fails(self, testbot):
        plugin = self._plugin(testbot)
        testbot.push_message("!otp addcmd echo")
        testbot.pop_message()
        testbot.push_message("!otp secret gbin@localhost")
        testbot.pop_message()
        testbot.pop_message()

        testbot.push_message("!echo pending")
        testbot.pop_message()
        assert len(plugin.backlog) == 1

        with patch.object(pyotp.TOTP, "verify", return_value=False):
            for attempt in range(1, OTP_MAX_NB_FAILS):
                testbot.push_message("000000")
                assert "Invalid OTP." in testbot.pop_message()
                assert plugin["secrets"]["gbin@localhost"][1] == attempt

            testbot.push_message("000000")
            assert "secret has been revoked" in testbot.pop_message()

        assert "gbin@localhost" not in plugin["secrets"]
        assert plugin.backlog == []

    def test_naive_lastotp_timestamp_compatibility(self, testbot):
        plugin = self._plugin(testbot)
        testbot.push_message("!otp addcmd echo")
        testbot.pop_message()
        testbot.push_message("!otp secret gbin@localhost")
        testbot.pop_message()
        testbot.pop_message()

        secret = plugin["secrets"]["gbin@localhost"][0]
        # Store a recent naive UTC timestamp (as legacy Errbot shelves might have).
        recent_naive = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
        with plugin.mutable("secrets") as secrets:
            secrets["gbin@localhost"] = (secret, 0, recent_naive)

        testbot.push_message("!echo works with naive")
        assert "works with naive" in testbot.pop_message()

        # Store an expired naive UTC timestamp.
        expired_naive = (datetime.datetime.now(datetime.UTC) - OTP_EXPIRATION - datetime.timedelta(minutes=5)).replace(
            tzinfo=None
        )
        with plugin.mutable("secrets") as secrets:
            secrets["gbin@localhost"] = (secret, 0, expired_naive)

        testbot.push_message("!echo expired naive")
        assert "OTP expired" in testbot.pop_message()
