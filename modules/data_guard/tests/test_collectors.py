"""Tests for DataGuard file-event collectors (agent-08, T-08-04).

Covers: every indicator collector over synthetic event streams, summary
attributes, process<->file relationships, raw-vs-derived separation, and
bounded (linear) resource use. Synthetic fixtures only.
"""

from __future__ import annotations

from modules.data_guard.collectors import (
    ARCHIVE_CREATED,
    BACKUP_CONFIG_CHANGED,
    EXTERNAL_STORAGE_CONNECTED,
    FILE_DELETED,
    FILE_MODIFIED,
    FILE_RENAMED,
    NETWORK_TRANSFER,
    SENSITIVE_DIRECTORY_ACCESS,
    collect_all,
    collect_archives,
    collect_backup_config,
    collect_deletions,
    collect_external_storage,
    collect_modifications,
    collect_process_file_relationships,
    collect_renames,
    collect_sensitive_dir_access,
    collect_transfers,
    event_to_observation,
)

from .conftest import make_event, make_events


def test_modifications_grouped_by_process_with_rate():
    events = make_events(50, event_type=FILE_MODIFIED, name="EvilApp") + make_events(
        7, event_type=FILE_MODIFIED, name="cp"
    )
    observations = collect_modifications(events, window_seconds=60.0)
    by_key = {obs.object_identifier: obs.attributes for obs in observations}
    assert "1234:EvilApp" in by_key
    assert "1234:cp" in by_key
    assert by_key["1234:EvilApp"]["modifications_count"] == 50
    assert by_key["1234:cp"]["modifications_count"] == 7
    assert by_key["1234:EvilApp"]["modifications_per_minute"] > 0
    assert by_key["1234:EvilApp"]["files"] == ["/Users/alice/Documents/notes.txt"] * 50


def test_renames_record_extension_changes_and_rate():
    events = [
        make_event(
            event_id=f"ev-{i}",
            event_type=FILE_RENAMED,
            file_path=f"/Users/alice/Documents/doc{i}.txt",
            target_path=f"/Users/alice/Documents/doc{i}.locked",
        )
        for i in range(5)
    ]
    observations = collect_renames(events, window_seconds=60.0)
    assert len(observations) == 1
    attrs = observations[0].attributes
    assert attrs["renames_count"] == 5
    assert len(attrs["extension_changes"]) == 5
    assert attrs["extension_changes"][0] == {
        "source": "/Users/alice/Documents/doc0.txt",
        "target": "/Users/alice/Documents/doc0.locked",
    }


def test_deletions_count_and_files():
    events = make_events(4, event_type=FILE_DELETED)
    observations = collect_deletions(events, window_seconds=60.0)
    assert len(observations) == 1
    assert observations[0].attributes["deletions_count"] == 4
    assert len(observations[0].attributes["files"]) == 4


def test_archives_summary_with_size_and_process():
    events = [
        make_event(
            event_id="ev-1",
            event_type=ARCHIVE_CREATED,
            file_path="/Users/alice/Archive.zip",
            size=12345,
        )
    ]
    observations = collect_archives(events, window_seconds=60.0)
    assert len(observations) == 1
    attrs = observations[0].attributes
    assert attrs["archives_count"] == 1
    assert attrs["archives"][0]["path"] == "/Users/alice/Archive.zip"
    assert attrs["archives"][0]["size"] == 12345


def test_transfers_bytes_and_destinations():
    events = [
        make_event(
            event_id=f"ev-{i}",
            event_type=NETWORK_TRANSFER,
            file_path=f"https://example{i}.bad/exfil",
            bytes_transferred=500_000_000,
        )
        for i in range(3)
    ]
    observations = collect_transfers(events, window_seconds=60.0)
    assert len(observations) == 1
    attrs = observations[0].attributes
    assert attrs["transfers"] == 3
    assert attrs["bytes_transferred"] == 1_500_000_000
    assert len(attrs["destinations"]) == 3


def test_backup_config_external_storage_sensitive_dir():
    events = [
        make_event(
            event_id="ev-1",
            event_type=BACKUP_CONFIG_CHANGED,
            file_path="/Library/Backups/Backup.plist",
        ),
        make_event(
            event_id="ev-2",
            event_type=EXTERNAL_STORAGE_CONNECTED,
            file_path="/Volumes/Backup Disk",
        ),
        make_event(
            event_id="ev-3",
            event_type=SENSITIVE_DIRECTORY_ACCESS,
            file_path="/Users/alice/Documents/secret.txt",
        ),
    ]
    backups = collect_backup_config(events)
    storage = collect_external_storage(events)
    sensitive = collect_sensitive_dir_access(
        events, sensitive_dirs=["/Users/alice/Documents"]
    )
    assert len(backups) == 1 and len(storage) == 1 and len(sensitive) == 1
    assert sensitive[0].attributes["matched_sensitive_dirs"] == [
        "/Users/alice/Documents"
    ]


def test_process_file_relationships_one_per_event():
    events = make_events(6)
    observations = collect_process_file_relationships(events)
    assert len(observations) == 6
    for obs in observations:
        assert obs.object_type == "process_file_relationship"
        assert obs.attributes["process"]["name"] == "EvilApp"


def test_collect_all_keeps_raw_and_derived_separate():
    events = make_events(3, event_type=FILE_MODIFIED) + make_events(
        2, event_type=FILE_DELETED
    )
    observations = collect_all(events, window_seconds=60.0)
    raw = [o for o in observations if o.object_type == "file_event"]
    summaries = [o for o in observations if o.object_type != "file_event"]
    assert len(raw) == 5
    assert any(o.object_type == "file_modification_summary" for o in summaries)
    assert any(o.object_type == "file_deletion_summary" for o in summaries)
    assert any(o.object_type == "process_file_relationship" for o in summaries)


def test_event_to_observation_shape():
    event = make_event()
    obs = event_to_observation(event)
    assert obs.object_type == "file_event"
    assert obs.source == "file_modified"
    assert obs.attributes["event_id"] == "ev-1"
    assert obs.attributes["process"]["name"] == "EvilApp"


def test_collectors_scale_linearly_with_stream_size():
    # Bounded resource use: collectors must remain linear in stream size and
    # never crash on large synthetic bursts (the monitor bounds ingestion).
    events = make_events(2000, event_type=FILE_MODIFIED)
    observations = collect_all(events, window_seconds=60.0)
    assert len([o for o in observations if o.object_type == "file_event"]) == 2000
    summary = next(
        o for o in observations if o.object_type == "file_modification_summary"
    )
    assert summary.attributes["modifications_count"] == 2000
