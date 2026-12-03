"""The host-tier SSH commands run as a NON-ROOT reader: sbin tools must resolve on a non-login PATH,
and ``sshd -T`` must fall back to a transient ssh-agent when the root-only host private keys stop it.
Network-device commands are not POSIX shells and must never be wrapped."""

from __future__ import annotations

from agent.collectors import linux_host, ssh_collect

_PREFIX = 'PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; '

_HOST_SBIN_COMMANDS = {
    "sshd": ssh_collect._SSHD_EFFECTIVE_COMMAND,
    "sysctl": ssh_collect._SYSCTL_COMMAND,
    "postconf": ssh_collect._POSTFIX_VERSION_COMMAND,
    "firewall-cmd": ssh_collect._FIREWALL_STATE_COMMAND,
    "systemctl": ssh_collect._AUDITD_STATE_COMMAND,
}


def test_every_host_command_that_runs_an_sbin_tool_appends_the_sbin_path() -> None:
    for tool, command in _HOST_SBIN_COMMANDS.items():
        assert command.startswith(_PREFIX), tool
        assert tool in command


def test_the_sbin_path_is_appended_never_prepended() -> None:
    # a binary the host already resolves must keep winning over an sbin copy
    assert ssh_collect._SBIN_PATH_PREFIX.startswith('PATH="$PATH:')


def test_network_device_commands_are_never_wrapped() -> None:
    for command in (ssh_collect._DEFAULT_COMMAND, ssh_collect._LLDP_COMMAND):
        assert "PATH=" not in command
        assert command.startswith("show ")


def test_sshd_tries_plain_sshd_first_then_a_transient_agent() -> None:
    command = ssh_collect._SSHD_EFFECTIVE_COMMAND.removeprefix(_PREFIX)
    plain, _, fallback = command.partition(" || ")
    assert plain == "sshd -T 2>/dev/null"
    assert fallback.startswith("{ ") and fallback.endswith(" }")
    assert 'eval "$(ssh-agent -s)"' in fallback
    assert 'sshd -T -o HostKeyAgent="$SSH_AUTH_SOCK" 2>/dev/null' in fallback


def test_the_transient_agent_is_killed_and_the_sshd_status_is_kept() -> None:
    fallback = ssh_collect._SSHD_EFFECTIVE_COMMAND.partition(" || ")[2]
    # the kill runs after sshd, whatever sshd returned, and the reader exits with sshd's status
    assert fallback.index("rc=$?") < fallback.index("ssh-agent -k")
    assert fallback.rstrip(" }").endswith("exit $rc;")
    # no stderr ever reaches the parsed stdout
    assert fallback.count("2>/dev/null") == 1
    assert "ssh-agent -k >/dev/null 2>&1" in fallback


_AGENT_FALLBACK_DUMP = """\
port 22
hostkeyagent /tmp/ssh-C0qABamth9Jo/agent.303
permitrootlogin without-password
passwordauthentication yes
permitemptypasswords no
x11forwarding yes
maxauthtries 6
ciphers chacha20-poly1305@openssh.com,aes128-ctr
macs hmac-sha2-256-etm@openssh.com,hmac-sha1
kexalgorithms curve25519-sha256,diffie-hellman-group14-sha256
"""


def test_the_extra_hostkeyagent_line_changes_no_parsed_field() -> None:
    without = "\n".join(
        line for line in _AGENT_FALLBACK_DUMP.splitlines() if not line.startswith("hostkeyagent ")
    )
    for parse in (
        linux_host.parse_password_authentication,
        linux_host.parse_root_login_permitted,
        linux_host.parse_permit_empty_passwords,
        linux_host.parse_x11_forwarding_enabled,
        linux_host.parse_max_auth_tries,
        linux_host.parse_weak_macs_offered,
        linux_host.parse_weak_ciphers_offered,
        linux_host.parse_weak_kex_offered,
        linux_host.parse_pq_kex_offered,
    ):
        assert parse(_AGENT_FALLBACK_DUMP) == parse(without), parse.__name__
    assert linux_host.parse_password_authentication(_AGENT_FALLBACK_DUMP) is True
    assert linux_host.parse_root_login_permitted(_AGENT_FALLBACK_DUMP) is False
    assert linux_host.parse_max_auth_tries(_AGENT_FALLBACK_DUMP) == 6
    assert linux_host.parse_weak_macs_offered(_AGENT_FALLBACK_DUMP) is True
