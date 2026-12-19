#!/usr/bin/env python3
"""Exercise staged-rootfs reuse with tiny archives and an owned fake transformer."""
import importlib
from contextlib import closing
import io
import json
from pathlib import Path
import shutil
import sqlite3
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

sys.dont_write_bytecode = True
SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS/'lib'))
sys.path.insert(0, str(SCRIPTS/'rootfs'))
import ios_native_build as builder
guest_user = importlib.import_module('guest_user')


class IosRootfsCacheTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.sdk = self.root/'sdk'
        self.output = self.root/'stage'
        self.cache = self.root/'cache'
        self.work = self.root/'host-work'
        self.native = self.root/'native'
        self.archive = self.root/'rootfs.tar.gz'
        self.calls = dict(verify=0, prepare=0, host=0, accounts=0, transform=0, zip=0)
        self.invalid_provenance = False
        self.fail_transform = False
        self.profile = 'base'
        self.make_archive('original')
        for relative in ('rootfs/verify-rootfs-profile.py', 'rootfs/rootfs_tool.py', 'rootfs/guest_user.py',
                         'rootfs/source_contract.py', 'lib/ios_native_build.py', 'build/prepare-ios-rootfs.sh'):
            destination = self.sdk/'scripts'/relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(SCRIPTS/relative, destination)
        pins = json.loads((SCRIPTS.parent/'docs/toolchains/runtime-pins.json').read_text())
        pins['alpine']['minirootfs']['aarch64']['sha256'] = builder.sha(self.archive)
        self.pins = self.sdk/'docs/toolchains/runtime-pins.json'
        self.pins.parent.mkdir(parents=True)
        self.pins.write_text(json.dumps(pins))
        self.native_pins = self.sdk/'native/ios/sources.json'
        self.native_pins.parent.mkdir(parents=True)
        self.native_pins.write_text('{}')
        self.transformer = self.work/'build-host/tools/fakefsify'
        self.transformer.parent.mkdir(parents=True)
        self.transformer.write_text('fake-transformer-v1')
        (self.work/'build-host/build.ninja').write_text('fake host build')
        patch = self.native/'resources/RootfsPatch.bundle/patch'
        patch.parent.mkdir(parents=True)
        patch.write_text('native patch v1')
        (self.native/'resources/libvdso.so.elf').write_bytes(b'vdso-v1')
        self.original_run = builder.run
        for patcher in (mock.patch.object(builder, 'SDK', self.sdk),
                        mock.patch.object(builder, 'PINS', self.native_pins),
                        mock.patch.object(builder.sys, 'path', list(sys.path)),
                        mock.patch.object(builder, 'prepare', side_effect=self.prepare),
                        mock.patch.object(builder, 'run', side_effect=self.run_command)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def make_archive(self, marker):
        elf = bytearray(64)
        elf[:6] = b'\x7fELF\x02\x01'
        elf[18:20] = (183).to_bytes(2, 'little')
        with tarfile.open(self.archive, 'w:gz') as archive:
            for name, payload in (('bin/busybox', bytes(elf)), ('sbin/apk', b'apk'),
                                  ('etc/apk/repositories', b'https://example.invalid'), ('marker', marker.encode())):
                entry = tarfile.TarInfo(name)
                entry.mode = 0o755 if name.startswith(('bin/', 'sbin/')) else 0o644
                entry.size = len(payload)
                archive.addfile(entry, io.BytesIO(payload))
            shell = tarfile.TarInfo('bin/sh')
            shell.type = tarfile.SYMTYPE
            shell.linkname = 'busybox'
            shell.mode = 0o777
            archive.addfile(shell)

    def prepare(self, _cache):
        self.calls['prepare'] += 1
        if self.invalid_provenance:
            raise ValueError('source provenance mismatch')
        return self.work, self.sdk/'ish', self.sdk/'glue'

    def run_command(self, args, **kwargs):
        command = str(args[0])
        if command == 'python3' and Path(args[1]).name == 'verify-rootfs-profile.py':
            self.calls['verify'] += 1
            # The real base verifier checks this tiny ELF/archive fixture. For
            # the profile-key test, its other validated profile uses the same fixture.
            verification = list(args)
            verification[0] = sys.executable
            verification[verification.index('--profile') + 1] = 'base'
            return self.original_run(verification, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if command == 'ninja':
            self.calls['host'] += 1
        elif command == 'python3' and Path(args[1]).name == 'guest_user.py':
            self.calls['accounts'] += 1
            shutil.copy2(self.archive, args[args.index('--output') + 1])
        elif Path(command) == self.transformer:
            self.calls['transform'] += 1
            destination = Path(args[-1])
            (destination/'data').mkdir(parents=True)
            (destination/'data/payload').write_text(builder.sha(Path(args[-2])))
            if self.fail_transform:
                raise subprocess.CalledProcessError(1, args)
            with closing(sqlite3.connect(destination/'meta.db')) as connection:
                connection.executescript('create table paths(path blob primary key,inode integer); create table stats(inode integer primary key,stat blob);')
                connection.execute("insert into paths values(x'',1)")
                connection.execute('insert into stats values(1,?)', (struct.pack('<IIII', 0o40755, 0, 0, 0),))
                connection.commit()
        elif command == 'ditto':
            self.calls['zip'] += 1
            source, destination = map(Path, args[-2:])
            with zipfile.ZipFile(destination, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
                for path in [source, *source.rglob('*')]:
                    archive.write(path, path.relative_to(source.parent))
        else:
            self.fail('unexpected build command: '+str(args))

    def stage(self):
        builder.rootfs(self.archive, self.output, self.cache, self.native, self.profile, builder.sha(self.archive))

    def transforms(self, expected):
        for key in ('accounts', 'transform', 'zip'):
            self.assertEqual(self.calls[key], expected, key)

    def test_unchanged_stage_is_freshly_verified_and_keeps_app_manifest_extensions(self):
        self.stage()
        manifest = self.output/'manifest.json'
        data = json.loads(manifest.read_text())
        data.update(sdk_source={'source': 'locked-sdk', 'revision': 'revision'}, alpine_version='pinned-version')
        manifest.write_text(json.dumps(data))
        before = builder.rootfs_artifact_hashes(self.output)
        self.stage()
        self.transforms(1)
        self.assertEqual(self.calls['verify'], 2)
        self.assertEqual(self.calls['prepare'], 2)
        self.assertEqual(self.calls['host'], 2)
        self.assertEqual(builder.rootfs_artifact_hashes(self.output), before)
        self.assertEqual(json.loads(manifest.read_text()), data)
        sidecar = json.loads((self.output/'resources/linux-runtime-manifest.json').read_text())
        self.assertNotIn('sdk_source', sidecar)

    def test_transformation_sources_host_tool_and_native_resources_invalidate_reuse(self):
        self.stage()
        paths = [self.sdk/'scripts/rootfs/guest_user.py', self.sdk/'scripts/rootfs/rootfs_tool.py',
                 self.sdk/'scripts/lib/ios_native_build.py', self.sdk/'scripts/build/prepare-ios-rootfs.sh',
                 self.native_pins, self.transformer, self.native/'resources/RootfsPatch.bundle/patch',
                 self.native/'resources/libvdso.so.elf']
        for count, path in enumerate(paths, 2):
            with self.subTest(path=path):
                path.write_bytes(path.read_bytes()+b'\n')
                self.stage()
                self.transforms(count)
        patch = self.native/'resources/RootfsPatch.bundle/patch'
        patch.unlink()
        self.stage()
        self.transforms(len(paths)+2)
        self.assertFalse((self.output/'resources/RootfsPatch.bundle/patch').exists())

    def test_archive_profile_pins_and_default_brand_invalidate_reuse(self):
        self.stage()
        self.make_archive('changed source')
        pins = json.loads(self.pins.read_text())
        pins['alpine']['minirootfs']['aarch64']['sha256'] = builder.sha(self.archive)
        self.pins.write_text(json.dumps(pins))
        self.stage()
        self.transforms(2)
        self.profile = 'toolchain'
        self.stage()
        self.transforms(3)
        pins['rootfs_version'] += '-changed'
        self.pins.write_text(json.dumps(pins))
        self.stage()
        self.transforms(4)
        selected = guest_user.GuestUserProfile('sample', 'sample', '.sample')
        with mock.patch.object(guest_user, 'DEFAULT_PROFILE', selected):
            self.stage()
        self.transforms(5)
        manifest = json.loads((self.output/'manifest.json').read_text())
        self.assertEqual(manifest['brand_profile']['brand_id'], 'sample')
        self.assertEqual(manifest['rootfs_version'], pins['rootfs_version'])

    def test_corrupt_missing_and_extra_output_artifacts_rebuild(self):
        self.stage()
        mutations = [
            lambda: (self.output/'resources/alpine-rootfs.zip').write_bytes(b'broken zip'),
            lambda: (self.output/'guest-user-rootfs.tar.gz').write_bytes(b'broken account archive'),
            lambda: (self.output/'resources/linux-runtime-manifest.json').write_text('{}'),
            lambda: (self.output/'manifest.json').write_text('{}'),
            lambda: (self.output/'rootfs-cache.json').write_text('{'),
            lambda: (self.output/'resources/alpine-rootfs/data/payload').write_text('changed'),
            lambda: (self.output/'resources/alpine-rootfs/data/unexpected').write_text('extra'),
            lambda: (self.output/'resources/alpine-rootfs/data/empty').mkdir(),
            lambda: (self.output/'resources/alpine-rootfs/data/payload').chmod(0o777),
            lambda: (self.output/'resources/libvdso.so.elf').unlink(),
            lambda: (self.output/'resources/alpine-rootfs.zip').unlink(),
            lambda: (self.output/'guest-user-rootfs.tar.gz').unlink(),
            lambda: shutil.rmtree(self.output/'resources/alpine-rootfs'),
        ]
        for count, mutation in enumerate(mutations, 2):
            with self.subTest(mutation=count):
                mutation()
                self.stage()
                self.transforms(count)

    def test_invalid_fakefs_root_is_not_reused_even_with_matching_recorded_hashes(self):
        self.stage()
        with closing(sqlite3.connect(self.output/'resources/alpine-rootfs/meta.db')) as connection:
            connection.execute('update stats set stat=? where inode=1', (struct.pack('<IIII', 0o755, 0, 0, 0),))
            connection.commit()
        cache = self.output/'rootfs-cache.json'
        record = json.loads(cache.read_text())
        record['artifacts'] = builder.rootfs_artifact_hashes(self.output)
        cache.write_text(json.dumps(record))
        self.stage()
        self.transforms(2)

    def test_archive_and_source_validation_fail_before_reusing_or_mutating_stage(self):
        self.stage()
        before = builder.rootfs_artifact_hashes(self.output)
        digest = builder.sha(self.archive)
        self.archive.write_bytes(b'corrupt source archive')
        with self.assertRaises(subprocess.CalledProcessError):
            builder.rootfs(self.archive, self.output, self.cache, self.native, self.profile, digest)
        self.transforms(1)
        self.assertEqual(self.calls['prepare'], 1)
        self.assertEqual(builder.rootfs_artifact_hashes(self.output), before)
        self.make_archive('original')
        # Refresh the valid tiny fixture's source pin (gzip headers can differ).
        pins = json.loads(self.pins.read_text())
        pins['alpine']['minirootfs']['aarch64']['sha256'] = builder.sha(self.archive)
        self.pins.write_text(json.dumps(pins))
        self.invalid_provenance = True
        with self.assertRaisesRegex(ValueError, 'source provenance'):
            self.stage()
        self.transforms(1)
        self.assertEqual(builder.rootfs_artifact_hashes(self.output), before)

    def test_clean_stage_and_failed_transform_cannot_reuse_an_old_receipt(self):
        self.stage()
        shutil.rmtree(self.output)
        self.stage()
        self.transforms(2)
        self.transformer.write_text('transformer-v2')
        self.fail_transform = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.stage()
        self.assertFalse((self.output/'rootfs-cache.json').exists())
        self.fail_transform = False
        self.stage()
        self.assertEqual(self.calls['transform'], 4)
        self.assertEqual(self.calls['zip'], 3)


if __name__ == '__main__':
    unittest.main()
