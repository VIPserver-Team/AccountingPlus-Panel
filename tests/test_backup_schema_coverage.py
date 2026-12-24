"""A platform backup taken at any schema the application has had must stay previewable and restorable: every migration version has to be in ng.backup.archive.COMPATIBLE.
(Schema 60 once shipped without it: every backup taken after the upgrade was reported `backup_incompatible`.)"""
from ng.backup.archive import COMPATIBLE
from ng.migrate import HEAD, MIGRATIONS


def test_every_migration_version_is_a_restorable_backup_schema():
    versions = {str(step.version) for step in MIGRATIONS if step.version >= 2}
    assert str(HEAD) in versions
    assert versions <= COMPATIBLE, sorted(versions - COMPATIBLE, key=int)
