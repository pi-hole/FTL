"""
Pi-hole FTL API tests -- what a Teleporter archive may and may not carry.

An imported archive contains a complete pihole.toml and is installed as the
running configuration.  Parsing it is not the same as accepting it: every value
has to pass the validator its config item declares, exactly as it would when set
through PATCH /api/config, the CLI or an environment variable.  Otherwise the
import is a way to put a value into the configuration that every other path
refuses - an embedded newline in a dnsmasq-bound option, for instance, carries a
second directive into the generated dnsmasq configuration.

Separately, an item the API may not set is not settable by uploading a file
through the API either: the archive is imported, but that one value stays as it
is configured on this host.

Each test builds an archive from the configuration currently in effect and
changes a single value in it.

The file is named ``test_n_*`` so it runs after ``test_m_mutations.py`` and
before ``test_openapi.py``, whose teleporter round-trip expects an importable
archive.

Usage:
    pytest test/api/test_n_teleporter_validation.py -v
"""

import io
import json
import os
import re
import sqlite3
import tarfile
import threading
import time
import zipfile

import pytest

from libs.FTLAPI import AuthenticationMethods

PIHOLE_TOML = "/etc/pihole/pihole.toml"
BACKUP_DIR = "/etc/pihole/config_backups"
DHCP_LEASES = "/etc/pihole/dhcp.leases"
FTL_LOG = "/var/log/pihole/FTL.log"
RESTART_MARKER = "CLI password set and stored in file"
STARTED_MARKER = "########## FTL started on"


def _log_end():
    """Byte offset of the end of FTL.log."""
    try:
        with open(FTL_LOG, "r", errors="replace") as f:
            f.seek(0, 2)
            return f.tell()
    except FileNotFoundError:
        return 0


def _wait_for_restart(start_pos, timeout=30, marker=RESTART_MARKER):
    """Block until a restarted FTL has re-initialised.

    An accepted import sets restart_ftl(). Probing the API is no good, it
    can answer from the process that is going away, so watch the log for
    the marker the new one writes.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with open(FTL_LOG, "r", errors="replace") as f:
                f.seek(start_pos)
                for line in f:
                    if marker in line:
                        return
        except FileNotFoundError:
            pass
        time.sleep(0.25)
    raise AssertionError("FTL did not come back within %ds of an import" % timeout)


def _wait_for_v5_restart(ftl, start_pos, timeout=30):
    """Like _wait_for_restart(), for an import that rebuilds the configuration.

    The usual marker is a debug message and the migrated configuration does
    not carry the debug flags of this test setup, so wait for the new
    process's start line and then for its API to answer. The start line is
    written by the process that replaced the old one, so an answer after it
    cannot come from the process that went away.
    """
    _wait_for_restart(start_pos, timeout, STARTED_MARKER)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        # GET() returns None while nothing listens
        data = ftl.GET("/api/info/version")
        if data and "version" in data:
            return
        time.sleep(0.25)
    raise AssertionError("API did not answer within %ds of a restart" % timeout)


def _archive(toml_text: str) -> bytes:
    """Pack a pihole.toml into a Teleporter ZIP archive."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("etc/pihole/pihole.toml", toml_text)
    return buf.getvalue()


def _current_toml() -> str:
    with open(PIHOLE_TOML, "r", encoding="utf-8") as fp:
        return fp.read()


def _replace(toml_text: str, key: str, value: str) -> str:
    """Replace the value of ``key`` in the TOML text, keeping its indentation.

    Arrays are written across several lines, so an assignment opening with "["
    consumes the following lines up to the one closing it. Replacing only the
    first line would leave a stray "]" behind and the archive would be rejected
    as malformed TOML rather than by the validator under test.
    """
    lines = toml_text.splitlines(keepends=True)
    start = next((i for i, line in enumerate(lines)
                  if re.match(r"^\s*" + re.escape(key) + r"\s*=", line)), None)
    assert start is not None, f"{key} not found in {PIHOLE_TOML}"

    end = start
    if re.match(r"^\s*" + re.escape(key) + r"\s*=\s*\[", lines[start]) and \
       "]" not in lines[start].split("=", 1)[1]:
        while "]" not in lines[end]:
            end += 1
            assert end < len(lines), f"unterminated array for {key}"

    indent = re.match(r"^\s*", lines[start]).group(0)
    return "".join(lines[:start] + [f"{indent}{key} = {value}\n"] + lines[end + 1:])


def _import(ftl, toml_text: str):
    return ftl.POST("/api/teleporter", None, AuthenticationMethods.HEADER,
                    {"file": ("teleporter.zip", _archive(toml_text), "application/zip")})


# Each entry is a value no other way of configuring FTL would accept.
INVALID_VALUES = [
    # An embedded newline carries a second directive into dnsmasq.conf
    ("hostRecord", '"pi.hole,127.0.0.1\\nlog-queries"', "dns.hostRecord"),
    # Same, in an array
    ("cnameRecords", '[ "a.com,b.com\\nlog-queries" ]', "dns.cnameRecords"),
    # Not a valid IP/hostname pair
    ("hosts", '[ "not-an-ip somehost" ]', "dns.hosts"),
]


@pytest.mark.parametrize("key,value,expected_item", INVALID_VALUES,
                         ids=[v[2] for v in INVALID_VALUES])
def test_invalid_value_is_refused(ftl, key, value, expected_item):
    """An archive carrying an invalid value is refused, naming the item."""
    before = _current_toml()

    # The import stops at the first item that does not validate, so the archive
    # must contain exactly one. The shipped test configuration carries an
    # internationalized host name in dns.hosts which our own validator rejects,
    # and that would otherwise be reported instead of the value under test.
    archive = before if key == "hosts" else _replace(before, "hosts", "[]")
    response = _import(ftl, _replace(archive, key, value))

    assert "error" in response, \
        f"{expected_item}: archive was accepted, response: {response}"
    hint = str(response["error"].get("hint", ""))
    assert expected_item in hint, \
        f"{expected_item}: not named in the rejection, hint was: {hint}"

    # A refused import must not have changed anything
    assert _current_toml() == before, \
        f"{expected_item}: configuration was modified by a refused import"


def test_import_not_written(ftl):
    """An import that cannot be written to pihole.toml is reported as a
    failure and leaves the running configuration alone."""
    before = _current_toml()
    limit = ftl.GET("/api/config/dns/blockTTL")["config"]["dns"]["blockTTL"]
    archive = _replace(_replace(before, "hosts", "[]"), "blockTTL", str(limit + 1))

    # A directory in place of the temporary file keeps even root from writing
    os.mkdir(PIHOLE_TOML + ".tmp")
    try:
        response = _import(ftl, archive)
    finally:
        os.rmdir(PIHOLE_TOML + ".tmp")

    assert response.get("error", {}).get("key") == "internal_error", response
    assert "Could not save" in response["error"]["hint"], response
    assert _current_toml() == before
    assert ftl.GET("/api/config/dns/blockTTL")["config"]["dns"]["blockTTL"] == limit


def test_import_failing_after_config(ftl):
    """pihole.toml is installed before a broken gravity.db ends the import, so
    FTL restarts to use it."""
    buf = io.BytesIO(_archive(_current_toml()))
    with zipfile.ZipFile(buf, "a") as zf:
        zf.writestr("etc/pihole/gravity.db", "not a database " * 10)
    pos = _log_end()
    response = ftl.POST("/api/teleporter", None, AuthenticationMethods.HEADER,
                        {"file": ("teleporter.zip", buf.getvalue(), "application/zip")})
    assert response.get("error", {}).get("key") == "bad_request", response
    assert "gravity.db" in response["error"]["hint"], response
    assert "were imported" in response["error"]["hint"], response
    _wait_for_restart(pos)


def test_import_waits_for_a_locked_gravity(ftl_url, api_session):
    """A list edit or gravity lookup running at the same time does not fail
    the import of the lists."""
    r = api_session.get(f"{ftl_url}/api/teleporter", timeout=30)
    assert r.status_code == 200, r.text

    pos = _log_end()
    db = sqlite3.connect("/etc/pihole/gravity.db", isolation_level=None,
                         check_same_thread=False)
    db.execute("BEGIN IMMEDIATE")
    release = threading.Timer(0.3, lambda: db.execute("ROLLBACK"))
    release.start()
    try:
        r = api_session.post(f"{ftl_url}/api/teleporter", timeout=30,
                             data={"import": json.dumps({"gravity": {"group": True}})},
                             files={"file": ("teleporter.zip", r.content, "application/zip")})
    finally:
        release.join()
        db.close()
    assert r.status_code == 200, r.text
    assert r.json()["files"] == ["etc/pihole/gravity.db->group"]
    _wait_for_restart(pos)


def test_file_name_with_space(ftl):
    """An upload whose file name has a space in it, as browsers name a second
    download, is read like any other."""
    key, value, expected_item = INVALID_VALUES[0]
    archive = _replace(_replace(_current_toml(), "hosts", "[]"), key, value)
    response = ftl.POST("/api/teleporter", None, AuthenticationMethods.HEADER,
                        {"file": ("pi-hole teleporter (1).zip", _archive(archive),
                                  "application/zip")})

    # Refused for the value inside, so the upload itself was accepted
    assert "error" in response, f"archive was accepted, response: {response}"
    hint = str(response["error"].get("hint", ""))
    assert expected_item in hint, f"upload not read, response: {response}"


def test_repeated_file_part(ftl):
    """An upload with a second file part imports the first one. The second is
    an archive of the other kind, so taking its name or appending its content
    would make the upload invalid."""
    before = _current_toml()
    pos = _log_end()
    response = ftl.POST("/api/teleporter", None, AuthenticationMethods.HEADER,
                        [("file", ("teleporter.zip", _archive(before), "application/zip")),
                         ("file", ("teleporter.tar.gz", _v5_archive("PRIVACYLEVEL=0\n"),
                                   "application/gzip"))])
    assert "error" not in response, f"refused: {response}"
    assert "etc/pihole/pihole.toml" in response["files"], f"not imported: {response}"
    _wait_for_restart(pos)

    assert _current_toml() == before, "configuration was changed by the second file"


def test_migrated_value_is_validated(ftl):
    """A value a migration produces is checked like any other.

    The migrations run once the whole file has been read, so a check sitting
    with the config items would not see what they assign. dns.revServer is the
    legacy form of dns.revServers[0] and is built by joining four strings.
    """
    before = _current_toml()
    archive = _replace(before, "hosts", "[]") + (
        "\n[dns.revServer]\n"
        "active = true\n"
        'cidr = "192.168.0.0/24"\n'
        'target = "192.168.0.1"\n'
        'domain = "local\\nlog-queries"\n'
    )

    response = _import(ftl, archive)

    assert "error" in response, f"the migrated value was accepted: {response}"
    hint = str(response["error"].get("hint", ""))
    assert "dns.revServers" in hint, f"not named in the rejection, hint was: {hint}"

    assert _current_toml() == before, \
        "configuration was modified by a refused import"


# Items the API may not set are not settable by uploading a file through the
# API either, otherwise the archive would be the way around that restriction.
LOCKED_ITEMS = [
    ("dnsmasq_lines", '[ "log-queries" ]', "misc.dnsmasq_lines"),
    ("advancedOpts", '[ "put_delete_auth_file", "/etc/pihole/pihole.toml" ]',
     "webserver.advancedOpts"),
    # Relocating the document root is host-only; "/" would serve the filesystem
    ("webroot", '"/"', "webserver.paths.webroot"),
]


@pytest.mark.parametrize("key,value,dotted", LOCKED_ITEMS,
                         ids=[i[2] for i in LOCKED_ITEMS])
def test_locked_item_is_not_carried_over(ftl, key, value, dotted):
    """An archive changing a host-only item is imported without that change."""
    before = _config_value(ftl, dotted)

    pos = _log_end()
    response = _import(ftl, _replace(_current_toml(), key, value))
    assert "error" not in response, f"{dotted}: refused: {response}"
    _wait_for_restart(pos)

    assert _config_value(ftl, dotted) == before, \
        f"{dotted}: archive changed it"


def _config_value(ftl, dotted: str):
    node = ftl.GET("/api/config/" + dotted.replace(".", "/"))["config"]
    for part in dotted.split("."):
        node = node[part]
    return node


def _v5_archive(ftl_conf: str) -> bytes:
    """Pack a pihole-FTL.conf into a v5 Teleporter tar.gz archive."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = ftl_conf.encode("utf-8")
        info = tarfile.TarInfo("pihole-FTL.conf")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _import_v5(ftl, ftl_conf: str):
    return ftl.POST("/api/teleporter", None, AuthenticationMethods.HEADER,
                    {"file": ("teleporter.tar.gz", _v5_archive(ftl_conf),
                              "application/gzip")})


def _v5_archive_with_files(ftl_conf: str, extra: dict[str, str]) -> bytes:
    """Pack a pihole-FTL.conf plus extra files into a v5 Teleporter tar.gz archive."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = ftl_conf.encode("utf-8")
        info = tarfile.TarInfo("pihole-FTL.conf")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
        for name, content in extra.items():
            data = content.encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


# A v5 archive carries the legacy pihole-FTL.conf instead of a pihole.toml and
# is migrated rather than parsed, but the same items are locked. The values
# are ordinary directories that every validator accepts, so only the lock can
# keep them out.
V5_LOCKED_ITEMS = [
    ("WEBROOT=/var/www", "webserver.paths.webroot"),
    ("WEBHOME=/html/admin/", "webserver.paths.webhome"),
]


@pytest.mark.parametrize("line,dotted", V5_LOCKED_ITEMS,
                         ids=[i[1] for i in V5_LOCKED_ITEMS])
def test_v5_archive_locked_item_is_not_carried_over(ftl, line, dotted):
    """A v5 archive changing a host-only item is imported without that change."""
    before = _config_value(ftl, dotted)
    toml_before = _current_toml()

    pos = _log_end()
    response = _import_v5(ftl, line + "\n")
    assert "error" not in response, f"{dotted}: refused: {response}"
    _wait_for_v5_restart(ftl, pos)

    try:
        assert _config_value(ftl, dotted) == before, \
            f"{dotted}: archive changed it"
    finally:
        # A v5 import rebuilds the whole configuration from the legacy files,
        # so put back the one the remaining tests expect
        pos = _log_end()
        response = _import(ftl, _replace(toml_before, "hosts", "[]"))
        assert "error" not in response, f"restoring the configuration failed: {response}"
        _wait_for_restart(pos)


def test_v5_archive_oversized_custom_list_is_truncated(ftl):
    """A v5 archive with a custom.list larger than tomlc17 allows is imported,
    but the oversized array is truncated during migration instead of breaking
    the next config reload."""
    limit = 1 << 14
    lines = [f"10.0.{i // 256}.{i % 256} host{i}.example.com" for i in range(limit + 5)]
    archive = _v5_archive_with_files("PRIVACYLEVEL=0\n", {"custom.list": "\n".join(lines) + "\n"})

    toml_before = _current_toml()
    pos = _log_end()
    response = ftl.POST("/api/teleporter", None, AuthenticationMethods.HEADER,
                        {"file": ("teleporter.tar.gz", archive, "application/gzip")})
    assert "error" not in response, f"refused: {response}"
    _wait_for_v5_restart(ftl, pos)

    try:
        hosts = _config_value(ftl, "dns.hosts")
        assert len(hosts) == limit, f"expected {limit} entries, got {len(hosts)}"
        assert hosts[0] == lines[0]
        assert hosts[-1] == lines[limit - 1]
    finally:
        pos = _log_end()
        response = _import(ftl, _replace(toml_before, "hosts", "[]"))
        assert "error" not in response, f"restoring the configuration failed: {response}"
        _wait_for_restart(pos)


def _set_read_only(ftl, toml_text: str, expected: bool, timeout=30):
    """Write pihole.toml and wait until FTL runs with misc.readOnly = expected.

    The API cannot set misc.readOnly, only the file can, and an edit of the
    file is taken in without a restart.
    """
    with open(PIHOLE_TOML, "w", encoding="utf-8") as fp:
        fp.write(toml_text)
    deadline = time.monotonic() + timeout
    while _config_value(ftl, "misc.readOnly") is not expected:
        assert time.monotonic() < deadline, \
            f"FTL did not pick up misc.readOnly = {expected} within {timeout}s"
        time.sleep(0.25)


def _backups():
    """Contents of the rotated pihole.toml copies."""
    found = {}
    for name in sorted(os.listdir(BACKUP_DIR)):
        with open(os.path.join(BACKUP_DIR, name), "rb") as fp:
            found[name] = fp.read()
    return found


def test_import_refused_in_read_only_mode(ftl, ftl_url, api_session):
    """In read-only mode an archive is refused before anything in it is
    installed, as PATCH /api/config refuses a change. Exporting still works."""
    before = _current_toml()
    was_read_only = _config_value(ftl, "misc.readOnly")
    read_only = _replace(before, "readOnly", "true")
    _set_read_only(ftl, read_only, True)

    pos = _log_end()
    accepted = False
    try:
        r = api_session.get(f"{ftl_url}/api/teleporter", timeout=30)
        assert r.status_code == 200, f"export refused: {r.text}"
        assert r.content[:4] == b"PK\x03\x04", "export is not a ZIP archive"

        theme = _config_value(ftl, "webserver.interface.theme")
        backups = _backups()
        archives = [
            ("teleporter.zip", "application/zip",
             _archive(_replace(_replace(before, "hosts", "[]"), "theme", '"lcars"'))),
            ("teleporter.tar.gz", "application/gzip",
             _v5_archive("PRIVACYLEVEL=0\n")),
        ]
        for name, mimetype, data in archives:
            r = api_session.post(f"{ftl_url}/api/teleporter",
                                 files={"file": (name, data, mimetype)}, timeout=30)
            accepted = accepted or r.status_code == 200
            assert r.status_code == 403, f"{name}: got {r.status_code}: {r.text}"
            assert r.json()["error"]["message"] == "The config is currently in read-only mode"

            assert _current_toml() == read_only, f"{name}: pihole.toml was changed"
            assert _backups() == backups, f"{name}: config backups were changed"
            assert _config_value(ftl, "webserver.interface.theme") == theme, \
                f"{name}: running configuration was changed"
    finally:
        # An accepted import restarts FTL, the file is put back afterwards
        if accepted:
            _wait_for_restart(pos)
        _set_read_only(ftl, before, was_read_only)


def test_import_restores_only_what_is_selected(ftl, ftl_url, api_session):
    """A v5 archive whose configuration is not selected leaves pihole.toml and
    its backups alone, and an import that restores nothing does not restart."""
    v5 = _v5_archive_with_files("PRIVACYLEVEL=3\n", {
        "dhcp.leases": "1999999999 aa:bb:cc:dd:ee:ff 192.168.1.50 host1 *\n"})
    toml, backups = _current_toml(), _backups()
    with open(DHCP_LEASES, "rb") as fp:
        leases = fp.read()

    def upload(name, archive, selection):
        r = api_session.post(f"{ftl_url}/api/teleporter", timeout=30,
                             data={"import": json.dumps(selection)},
                             files={"file": (name, archive, "application/octet-stream")})
        assert r.status_code == 200, r.text
        return r.json()["files"]

    pos = _log_end()
    nothing = {"config": False, "dhcp_leases": False, "gravity": {"group": False}}
    try:
        assert upload("teleporter.zip", _archive(toml), nothing) == []
        assert upload("teleporter.tar.gz", v5, nothing) == []
        assert upload("teleporter.tar.gz", v5, dict(nothing, dhcp_leases=True)) == [DHCP_LEASES]
        _wait_for_v5_restart(ftl, pos)
    finally:
        with open(DHCP_LEASES, "wb") as fp:
            fp.write(leases)

    with open(FTL_LOG, "r", errors="replace") as f:
        f.seek(pos)
        assert f.read().count("Restarting FTL: ") == 1
    assert _current_toml() == toml
    assert _backups() == backups


def test_v5_groups_are_restored_unchanged(ftl, ftl_url, api_session):
    """Groups imported from a v5 archive match it, including the default group."""
    def groups():
        with sqlite3.connect("file:/etc/pihole/gravity.db?mode=ro", uri=True) as db:
            db.row_factory = sqlite3.Row
            return [dict(row) for row in db.execute(
                'SELECT id,enabled,name,date_added,date_modified,description FROM "group"')]

    before, pos = groups(), _log_end()
    archive = _v5_archive_with_files("PRIVACYLEVEL=3\n", {"group.json": json.dumps(before)})
    r = api_session.post(f"{ftl_url}/api/teleporter", timeout=30,
                         data={"import": json.dumps({"gravity": {"group": True}})},
                         files={"file": ("teleporter.tar.gz", archive, "application/gzip")})
    assert r.json().get("files") == ["group.json"], r.text
    _wait_for_v5_restart(ftl, pos)
    assert groups() == before


# ---------------------------------------------------------------------------
# tomlc17 parser robustness
# ---------------------------------------------------------------------------

TOMLC17_PARSE_ERRORS = [
    # tomlc17 ARRAY_MAX is 16384
    ("hosts", "[" + ", ".join(['"127.0.0.1 h%d.invalid"' % i for i in range((1 << 14) + 1)]) + "]",
     "oversized-array"),
    # tomlc17 LITBUF_SIZE is 120; a number literal that fills it is rejected
    ("blockTTL", "1" * 200, "number-too-long"),
]


@pytest.mark.parametrize("key,value,case", TOMLC17_PARSE_ERRORS,
                         ids=[c[2] for c in TOMLC17_PARSE_ERRORS])
def test_tomlc17_parse_robustness_is_refused(ftl, key, value, case):
    """Malformed/oversized TOML rejected by tomlc17 must not be imported."""
    before = _current_toml()
    response = _import(ftl, _replace(before, key, value))

    assert "error" in response, f"{case}: archive was accepted, response: {response}"
    assert _current_toml() == before, f"{case}: configuration was modified by a refused import"

