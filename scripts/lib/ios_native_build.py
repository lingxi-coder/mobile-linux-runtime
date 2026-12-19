#!/usr/bin/env python3
"""Reproducible iSH native support. All mutable work is confined to explicit cache/output."""
import argparse, hashlib, json, os, pathlib, plistlib, shutil, sqlite3, stat, struct, subprocess, sys, tarfile, tempfile
from contextlib import closing
sys.dont_write_bytecode = True
from sdk_artifact_identity import source_identity
P=pathlib.Path
SDK=P(__file__).resolve().parents[2]
PINS=SDK/'native/ios/sources.json'
def run(args, **kwargs):
    print('+', ' '.join(map(str,args)),flush=True)
    return subprocess.run(list(map(str,args)),check=True,**kwargs)
def sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()
def tool(command): return subprocess.check_output(command,text=True).strip()
def copytree(src,dst): shutil.copytree(src,dst,dirs_exist_ok=True)
def apply_source_patch(root,name):
    # git apply silently skips these files when the cache sits inside a host
    # repository: its current-directory prefix is unrelated to the patch paths.
    run(['patch','-F','0','-p1','-d',root,'-i',SDK/'native/ios/patches'/name])
PATCH_MARKERS = {
    'fs/sock.c': ('lx_ish_sock_policy_hook_version',),
    'kernel/resource.c': (
        'lx_ish_guest_execution_resident_bytes',
        'lx_ish_guest_execution_context_active',
    ),
}
SOURCE_PATCH_MARKERS = {
    'fs/fake.c': ('lx_mount_install_link', 'owned_link_target'),
    'fs/lx_mount_path_guard.h': ('lx_mount_parent_fd', 'lx_mount_link_matches'),
}
OPENMINIS_PATCH_MARKERS = {
    'src/ios/iSH/ISHShellExecutor.m': (
        '_executionsByContext', 'terminateRawContext:', 'disposeRawContext:', 'lx_raw_read_step',
    ),
    'src/ios/iSH/ISHKernel.m': ('@"execution_context"',),
    'src/ios/iSH/lx_raw_stdio_reader.h': ('LX_RAW_READ_EOF', 'LX_RAW_READ_ERROR'),
}

def prepared_work_matches(work, identity):
    marker = work/'prepared'
    if not marker.is_file() or marker.read_text() != identity:
        return False
    for relative, symbols in {**PATCH_MARKERS, **SOURCE_PATCH_MARKERS}.items():
        source = work/'ish'/relative
        if not source.is_file(): return False
        text = source.read_text()
        if any(symbol not in text for symbol in symbols): return False
    for relative, symbols in OPENMINIS_PATCH_MARKERS.items():
        source = work/'openminis'/relative
        if not source.is_file(): return False
        text = source.read_text()
        if any(symbol not in text for symbol in symbols): return False
    return True

def required_policy_symbols(binary):
    output = tool(['xcrun','nm','-gU',binary])
    defined = {line.split()[-1] for line in output.splitlines() if line.split()}
    missing = {'_'+symbol for symbols in PATCH_MARKERS.values() for symbol in symbols} - defined
    if missing: raise SystemExit('iSH policy hooks missing from native archive: '+', '.join(sorted(missing)))

def source(name,pins,cache):
    info=pins['sources'][name]; revision=info['revision']; repo=cache/'git'/f'{name}.git'
    repo.parent.mkdir(parents=True,exist_ok=True)
    if not repo.exists(): run(['git','init','--bare',repo])
    exists=subprocess.run(['git',f'--git-dir={repo}','cat-file','-e',revision+'^{commit}'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
    if not exists: run(['git',f'--git-dir={repo}','fetch','--depth=1',info['url'],revision])
    root=cache/'sources'/f'{name}-{revision}'
    if not (root/'.source-revision').exists():
        root.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryFile() as archive:
            run(['git',f'--git-dir={repo}','archive',revision],stdout=archive);archive.seek(0)
            with tarfile.open(fileobj=archive) as tar: tar.extractall(root,filter='data')
        (root/'.source-revision').write_text(revision)
    return root

def prepare(cache):
    pins=json.loads(PINS.read_text())
    for name,digest in pins['sources']['openminis']['vendored_files'].items():
        if sha(SDK/'native/ios/upstream/openminis'/name)!=digest: raise SystemExit('upstream source hash mismatch: '+name)
    for name,digest in pins['patches'].items():
        if sha(SDK/'native/ios/patches'/name)!=digest: raise SystemExit('patch hash mismatch: '+name)
    for name,digest in pins.get('support_files', {}).items():
        if sha(SDK/'native/ios'/name)!=digest: raise SystemExit('support file hash mismatch: '+name)
    identity=hashlib.sha256(PINS.read_bytes()+P(__file__).read_bytes()).hexdigest()
    work=cache/'work'/identity[:20];ish=work/'ish';glue=work/'openminis'
    if not prepared_work_matches(work,identity):
        if work.exists(): shutil.rmtree(work)
        copytree(source('ish',pins,cache),ish)
        for name in ['libapps','libarchive']: copytree(source(name,pins,cache),ish/'deps'/name)
        copytree(SDK/'native/ios/upstream/openminis',glue)
        for name in ('ish-socket-network-policy.patch','ish-fakefs-utf8-locale.patch','ish-task-wakeup-signal.patch','ish-mobile-mount-owner.patch','ish-nondestructive-mounts.patch','ish-truncate-cwd.patch','ish-covered-path-preservation.patch'):
            apply_source_patch(ish,name)
        shutil.copy2(SDK/'native/ios/lx_mount_path_guard.h',ish/'fs/lx_mount_path_guard.h')
        shutil.copy2(SDK/'native/ios/lx_raw_stdio_reader.h',glue/'src/ios/iSH/lx_raw_stdio_reader.h')
        for name in ('openminis-raw-stdio.patch','openminis-generic-environment.patch','openminis-explicit-overlay.patch','openminis-explicit-host-state.patch','openminis-default-user.patch','openminis-pty-exit-identity.patch','openminis-process-exit-leader.patch','openminis-raw-context-identity.patch','openminis-raw-reader-evidence.patch'):
            apply_source_patch(glue,name)
        (work/'prepared').write_text(identity)
        if not prepared_work_matches(work,identity):
            raise SystemExit('iSH policy patches were not applied to the native build tree')
    return work,ish,glue

def native(output,cache,configuration):
    work,ish,glue=prepare(cache); sdk=tool(['xcrun','--sdk','iphoneos','--show-sdk-path']); build=work/('build-ios-'+configuration)
    cross=work/'ios-cross.txt'
    cross.write_text("[binaries]\nc = ['clang', '-arch', 'arm64', '-isysroot', '"+sdk+"', '-miphoneos-version-min=18.0']\nar = 'ar'\nstrip = 'strip'\npkg-config = 'false'\n[host_machine]\nsystem = 'darwin'\ncpu_family = 'aarch64'\ncpu = 'aarch64'\nendian = 'little'\n[properties]\nneeds_exe_wrapper = true\nsys_root = '"+sdk+"'\n")
    if not (build/'build.ninja').exists(): run(['meson','setup',build,ish,'--cross-file',cross,'--buildtype='+configuration.lower(),'-Dlog=','-Dlog_handler=nslog','-Dkernel=ish','-Dengine=asbestos','-Dguest_arch=arm64'])
    run(['ninja','-C',build,'libish.a','libish_emu.a','libfakefs.a','vdso/arm64/libvdso.so.elf'])
    for part in ['lib','include/ish','resources']: (output/part).mkdir(parents=True,exist_ok=True)
    for name in ['libish.a','libish_emu.a','libfakefs.a']: shutil.copy2(build/name,output/'lib'/name)
    required_policy_symbols(output/'lib/libish.a')
    for path in ish.rglob('*.h'):
        if any(x.startswith('build') for x in path.relative_to(ish).parts): continue
        dest=output/'include/ish'/path.relative_to(ish);dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(path,dest)
    for path in build.glob('*.h'): shutil.copy2(path,output/'include/ish'/path.name)
    shutil.copy2(build/'vdso/arm64/libvdso.so.elf',output/'resources/libvdso.so.elf')
    copytree(ish/'app/RootfsPatch.bundle',output/'resources/RootfsPatch.bundle')
    # Explicit archive-only correction from the existing app build, preserving source.
    with tempfile.TemporaryDirectory(dir=cache) as temporary:
        temp=P(temporary);run(['ar','-x',output/'lib/libish_emu.a'],cwd=temp)
        member=temp/'asbestos_guest-arm64_gadgets-aarch64_bits.S.o'
        names=temp/'duplicate-gadgets.txt';names.write_text('_gadget_sxtw\n_gadget_uxtb\n_gadget_uxth\n_gadget_rev32\n')
        run(['xcrun','nmedit','-R',names,member])
        run(['xcrun','libtool','-static','-o',output/'lib/libish_emu.a',*temp.glob('*.o')])
    (output/'source-manifest.json').write_text(json.dumps({'source_manifest_sha256':sha(PINS),'pins':json.loads(PINS.read_text()),'configuration':configuration},indent=2)+'\n')
    return work,ish,glue

def native_input_hashes():
    hashes={str(p.relative_to(SDK)):sha(p) for base in [SDK/'ios/NativeSupport',SDK/'native/ios'] for p in base.rglob('*') if p.is_file()}
    for name in ['lib/ios_native_build.py','lib/sdk_artifact_identity.py','build/build-ios-native.sh','build/build-ios-xcframework.sh']:
        hashes['scripts/'+name]=sha(SDK/'scripts'/name)
    return hashes

def framework(output,cache,configuration,simulator_only):
    output.mkdir(parents=True,exist_ok=True);cache.mkdir(parents=True,exist_ok=True)
    revision,dirty=source_identity(SDK)
    source_hashes=native_input_hashes()
    if simulator_only: work,ish,glue=prepare(cache)
    else: work,ish,glue=native(output/'native',cache,configuration)
    specs=[('iphonesimulator','arm64','arm64-apple-ios18.0-simulator'),('iphonesimulator','x86_64','x86_64-apple-ios18.0-simulator')]
    if not simulator_only:specs.insert(0,('iphoneos','arm64','arm64-apple-ios18.0'))
    libraries=[]
    for platform,arch,triple in specs:
        target=output/'slices'/triple;fw=target/'MobileLinuxNativeSupport.framework';headers=fw/'Headers';modules=fw/'Modules';objects=target/'objects'
        for p in [headers,modules,objects]:p.mkdir(parents=True,exist_ok=True)
        for name in ['LXISHNativeBridge.h','LXISHKernelBridge.h','LXISHShellExecutorBridge.h','LXISHExecutionPolicy.h']:shutil.copy2(SDK/'ios/NativeSupport'/name,headers/name)
        (headers/'MobileLinuxNativeSupport.h').write_text('#import "LXISHNativeBridge.h"\n#import "LXISHKernelBridge.h"\n#import "LXISHShellExecutorBridge.h"\n#import "LXISHExecutionPolicy.h"\n')
        (headers/'module.modulemap').write_text('module MobileLinuxNativeSupport { umbrella header "MobileLinuxNativeSupport.h" export * }\n')
        (modules/'module.modulemap').write_text('framework module MobileLinuxNativeSupport { umbrella header "MobileLinuxNativeSupport.h" export * }\n')
        sdk=tool(['xcrun','--sdk',platform,'--show-sdk-path']);include=['-I',headers,'-I',output/'native/include','-I',output/'native/include/ish','-I',glue/'src/ios/iSH','-I',glue/'src/ios/NativeOffloads']
        for path in [*sorted((SDK/'ios/NativeSupport').glob('*.m')),*sorted((SDK/'ios/NativeSupport').glob('*.c'))]:
            args=['xcrun','clang','-target',triple,'-isysroot',sdk,'-fblocks',*include,'-c',path,'-o',objects/(path.name+'.o')]
            if path.suffix=='.m':args+=['-fobjc-arc']
            if platform=='iphoneos':args+=['-DISH_INTERNAL=1','-DGUEST_ARM64=1']
            run(args)
        swiftmodule=modules/'MobileLinuxNativeSupport.swiftmodule';swiftmodule.mkdir(exist_ok=True)
        # Swift module lookup omits the deployment version even though the
        # compiler target triple includes it (arm64-apple-ios-simulator, etc.).
        module_arch=f'{arch}-apple-ios'+('-simulator' if platform=='iphonesimulator' else '')
        run(['xcrun','swiftc','-language-mode','5','-parse-as-library','-whole-module-optimization','-emit-object','-emit-module','-enable-library-evolution','-module-name','MobileLinuxNativeSupport','-import-underlying-module','-I',headers,'-target',triple,'-sdk',sdk,'-module-cache-path',cache/'swift-modules','-emit-module-path',swiftmodule/(module_arch+'.swiftmodule'),'-emit-module-interface-path',swiftmodule/(module_arch+'.swiftinterface'),*sorted((SDK/'ios/NativeSupport').glob('*.swift')),'-o',objects/'native-swift.o'])
        inputs=list(objects.glob('*.o'))
        if platform=='iphoneos':inputs+=list((output/'native/lib').glob('*.a'))
        run(['xcrun','libtool','-static','-o',fw/'MobileLinuxNativeSupport',*inputs])
        if platform=='iphoneos': required_policy_symbols(fw/'MobileLinuxNativeSupport')
        (fw/'Info.plist').write_bytes(plistlib.dumps({'CFBundleIdentifier':'org.mobile-linux.NativeSupport','CFBundleName':'MobileLinuxNativeSupport','CFBundleExecutable':'MobileLinuxNativeSupport','CFBundlePackageType':'FMWK','CFBundleVersion':'1','CFBundleShortVersionString':'0.1.0','MinimumOSVersion':'18.0','CFBundleSupportedPlatforms':['iPhoneOS' if platform=='iphoneos' else 'iPhoneSimulator']}))
        libraries.append((platform,arch,fw))
    # xcodebuild takes one fat framework per platform variant.
    sim=[entry[2] for entry in libraries if entry[0]=='iphonesimulator'];fat=output/'fat-simulator/MobileLinuxNativeSupport.framework'
    if fat.exists():shutil.rmtree(fat)
    copytree(sim[0],fat)
    run(['xcrun','lipo','-create',*[f/'MobileLinuxNativeSupport' for f in sim],'-output',fat/'MobileLinuxNativeSupport'])
    # Both simulator architectures must be importable from the fat framework.
    shutil.copytree(sim[1]/'Modules/MobileLinuxNativeSupport.swiftmodule',fat/'Modules/MobileLinuxNativeSupport.swiftmodule',dirs_exist_ok=True)
    result=output/'MobileLinuxNativeSupport.xcframework'
    if result.exists():shutil.rmtree(result)
    args=['xcodebuild','-create-xcframework']
    for platform,arch,fw in libraries:
        if platform=='iphoneos':args+=['-framework',fw]
    args+=['-framework',fat,'-output',result];run(args)
    licenses=output/'licenses';licenses.mkdir(exist_ok=True)
    for source,name in [(SDK/'native/ios/upstream/openminis/LICENSE','OpenMinis-LICENSE'),(ish/'LICENSE.md','iSH-LICENSE.md'),(ish/'LICENSE.IOS','iSH-LICENSE.IOS'),(ish/'deps/libapps/LICENSE','libapps-LICENSE'),(ish/'deps/libarchive/COPYING','libarchive-COPYING')]:
        shutil.copy2(source,licenses/name)
    provenance=output/'source-provenance';provenance.mkdir(exist_ok=True)
    shutil.copy2(PINS,provenance/'sources.json')
    copytree(SDK/'native/ios/patches',provenance/'patches')
    (provenance/'README.txt').write_text('This native bundle combines OpenMinis, iSH, libapps and libarchive. Their original licenses and notices are supplied in ../licenses; no global relicensing is implied. sources.json identifies immutable corresponding-source revisions and the accompanying patches used by this build. SDK-owned source is identified by source_revision in native-support-manifest.json.\n')
    artifacts={str(p.relative_to(output)):sha(p) for base in [result,licenses,provenance] for p in base.rglob('*') if p.is_file()}
    (output/'native-support-manifest.json').write_text(json.dumps({'schema_version':1,'kind':'native-support','contains_rust':False,'source_revision':revision,'source_dirty':dirty,'source_file_sha256':source_hashes,'source_manifest_sha256':sha(PINS),'configuration':configuration,'slices':[entry[0]+'-'+entry[1] for entry in libraries],'artifacts':artifacts},indent=2)+'\n')

def verify_fakefs_root(rootfs):
    database = (rootfs/'meta.db').resolve(strict=True)
    with closing(sqlite3.connect(database.as_uri()+'?mode=ro', uri=True)) as connection:
        row = connection.execute("select stat from paths join stats using(inode) where path=x''").fetchone()
    if row is None or len(row[0]) != 16:
        raise ValueError('fakefs root metadata is missing or malformed')
    mode, = struct.unpack('<I', row[0][:4])
    if not stat.S_ISDIR(mode) or not (rootfs/'data').is_dir():
        raise ValueError('fakefs root must have directory type, not just permission bits')
    return mode

def rootfs_tree_hashes(root, follow_symlinks=False):
    """Hash the exact staged tree, including empty directories and permission bits."""
    entries = {}
    def visit(path, relative):
        metadata = path.stat() if follow_symlinks else path.lstat()
        mode = metadata.st_mode
        if stat.S_ISREG(mode):
            entries[relative] = {'mode': mode, 'sha256': sha(path)}
        elif stat.S_ISDIR(mode):
            entries[relative] = {'mode': mode}
            for child in sorted(path.iterdir()):
                visit(child, child.name if relative == '.' else relative+'/'+child.name)
        else:
            raise ValueError('rootfs cache requires regular files and directories: '+str(path))
    visit(root, '.')
    return entries

def rootfs_cache_inputs(archive, profile, native_output, fakefsify, brand_profile):
    paths = [PINS, SDK/'docs/toolchains/runtime-pins.json', SDK/'scripts/lib/ios_native_build.py',
             SDK/'scripts/build/prepare-ios-rootfs.sh']
    paths += [path for path in (SDK/'scripts/rootfs').rglob('*') if path.is_file() and path.suffix in ('.py', '.sh')]
    native_resources = {name: rootfs_tree_hashes(native_output/'resources'/name, follow_symlinks=True)
                        for name in ('RootfsPatch.bundle', 'libvdso.so.elf')}
    return {'archive_sha256': sha(archive), 'profile': profile, 'brand_profile': brand_profile,
            'source_files': {path.relative_to(SDK).as_posix(): sha(path) for path in paths},
            'fakefsify_sha256': sha(fakefsify), 'fakefsify_mode': fakefsify.stat().st_mode,
            'native_resources': native_resources,
            'rootfs_version': json.loads((SDK/'docs/toolchains/runtime-pins.json').read_text())['rootfs_version']}

def rootfs_artifact_hashes(output):
    return {'resources': rootfs_tree_hashes(output/'resources'),
            'guest_user_archive': rootfs_tree_hashes(output/'guest-user-rootfs.tar.gz')}

def rootfs_manifest(output, inputs, artifacts):
    resources = output/'resources'
    return {'schema_version':1,'platform':'ios','guest_abi':'aarch64','rootfs_version':inputs['rootfs_version'],
            'rootfs_zip_sha256':artifacts['resources']['alpine-rootfs.zip']['sha256'],
            'source_archive_sha256':inputs['archive_sha256'],
            'guest_user_archive_sha256':artifacts['guest_user_archive']['.']['sha256'],
            'source_manifest_sha256':inputs['source_files'][PINS.relative_to(SDK).as_posix()],
            'brand_profile':inputs['brand_profile'],
            'resources':{'rootfs_zip':str(resources/'alpine-rootfs.zip'),'rootfs_dir':str(resources/'alpine-rootfs'),
                         'default_mount':str(resources/'default_mount'),'vdso':str(resources/'libvdso.so.elf')}}

def reusable_rootfs_stage(output, inputs):
    try:
        if any(path.is_symlink() for path in (output/'rootfs-cache.json', output/'manifest.json')):
            return False
        record = json.loads((output/'rootfs-cache.json').read_text())
        if record.get('schema_version') != 1 or record.get('inputs') != inputs:
            return False
        artifacts = rootfs_artifact_hashes(output)
        if record.get('artifacts') != artifacts:
            return False
        expected = rootfs_manifest(output, inputs, artifacts)
        main = json.loads((output/'manifest.json').read_text())
        # The application adds these two fields after the SDK stages the rootfs.
        if {key: value for key, value in main.items() if key not in ('sdk_source', 'alpine_version')} != expected:
            return False
        if json.loads((output/'resources/linux-runtime-manifest.json').read_text()) != expected:
            return False
        verify_fakefs_root(output/'resources/alpine-rootfs')
        return True
    except (OSError, ValueError, KeyError, TypeError, AttributeError, sqlite3.Error):
        return False

def remove_rootfs_artifact(path):
    try: mode = path.lstat().st_mode
    except FileNotFoundError: return
    if stat.S_ISDIR(mode): shutil.rmtree(path)
    else: path.unlink()

def rootfs(archive,output,cache,native_output,profile,expected_sha256):
    output.mkdir(parents=True,exist_ok=True)
    run(['python3',SDK/'scripts/rootfs/verify-rootfs-profile.py','--archive',archive,'--arch','aarch64','--profile',profile,'--sha256',expected_sha256,'--receipt',output/'archive-verification.json'])
    work,ish,glue=prepare(cache);build=work/'build-host';env=os.environ.copy();env.pop('IPHONEOS_DEPLOYMENT_TARGET',None);env['LC_ALL']='en_US.UTF-8'
    if not (build/'build.ninja').exists():run(['meson','setup',build,ish,'--buildtype=release','-Dlog=','-Dkernel=ish','-Dengine=asbestos','-Dguest_arch=arm64'],env=env)
    run(['ninja','-C',build,'tools/fakefsify'],env=env)
    sys.path.insert(0, str(SDK/'scripts/rootfs'))
    from guest_user import DEFAULT_PROFILE
    selected = DEFAULT_PROFILE.validate()
    brand_profile = {'brand_id':selected.brand_id,'linux_user':selected.linux_user,'config_dir_name':selected.config_dir_name}
    inputs = rootfs_cache_inputs(archive, profile, native_output, build/'tools/fakefsify', brand_profile)
    if inputs['archive_sha256'] != expected_sha256:
        raise ValueError('archive changed after profile verification')
    if reusable_rootfs_stage(output, inputs):
        print('Reusing verified iOS rootfs stage: '+str(output), flush=True)
        return
    output.mkdir(parents=True,exist_ok=True);resources=output/'resources';resources.mkdir(exist_ok=True)
    if resources.is_symlink(): raise ValueError('rootfs resources must not be a symlink')
    remove_rootfs_artifact(output/'rootfs-cache.json')
    dest=resources/'alpine-rootfs'
    remove_rootfs_artifact(dest)
    # Verify the official input first, then apply the shared, hashed account layer.
    user_archive=output/'guest-user-rootfs.tar.gz'
    remove_rootfs_artifact(user_archive)
    run(['python3',SDK/'scripts/rootfs/guest_user.py','--archive',archive,'--output',user_archive,'--arch','aarch64','--cache',cache/'guest-user-apks'])
    run([build/'tools/fakefsify',user_archive,dest],env=env)
    verify_fakefs_root(dest)
    remove_rootfs_artifact(resources/'default_mount')
    (resources/'default_mount').mkdir()
    for name in ['RootfsPatch.bundle','libvdso.so.elf']:
        src=native_output/'resources'/name
        remove_rootfs_artifact(resources/name)
        if src.is_dir():copytree(src,resources/name)
        else:shutil.copy2(src,resources/name)
    zip_path=resources/'alpine-rootfs.zip'
    remove_rootfs_artifact(zip_path)
    run(['ditto','-c','-k','--sequesterRsrc','--keepParent',dest,zip_path])
    # The account layer above uses guest_user.py's default profile. Bind that
    # exact identity to the ZIP and place the sidecar beside it for native FFI.
    # The sidecar is written after the payload hash pass to avoid a hash cycle.
    sidecar = resources/'linux-runtime-manifest.json'
    remove_rootfs_artifact(sidecar)
    artifacts = rootfs_artifact_hashes(output)
    manifest = rootfs_manifest(output, inputs, artifacts)
    manifest_text = json.dumps(manifest, indent=2)+'\n'
    remove_rootfs_artifact(output/'manifest.json')
    (output/'manifest.json').write_text(manifest_text)
    sidecar.write_text(manifest_text)
    artifacts['resources']['linux-runtime-manifest.json'] = rootfs_tree_hashes(sidecar)['.']
    receipt = {'schema_version': 1, 'inputs': inputs, 'artifacts': artifacts}
    with tempfile.NamedTemporaryFile(mode='w', dir=output, prefix='.rootfs-cache-', delete=False) as staged:
        json.dump(receipt, staged, indent=2); staged.write('\n')
    os.replace(staged.name, output/'rootfs-cache.json')

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('action',choices=['native','framework','rootfs']);parser.add_argument('--output',type=P,required=True);parser.add_argument('--cache',type=P,required=True);parser.add_argument('--configuration',choices=['Debug','Release'],default='Release');parser.add_argument('--simulator-only',action='store_true');parser.add_argument('--kind',choices=['native-support'],default='native-support');parser.add_argument('--archive',type=P);parser.add_argument('--native-output',type=P);parser.add_argument('--profile',choices=['base','toolchain'],default='toolchain');parser.add_argument('--expected-archive-sha256');args=parser.parse_args();args.output=args.output.resolve();args.cache=args.cache.resolve();args.cache.mkdir(parents=True,exist_ok=True)
    if args.action=='native':native(args.output,args.cache,args.configuration)
    elif args.action=='framework':framework(args.output,args.cache,args.configuration,args.simulator_only)
    else:
        if args.archive is None or args.native_output is None or args.expected_archive_sha256 is None:parser.error('rootfs requires --archive, --native-output and --expected-archive-sha256')
        rootfs(args.archive.resolve(),args.output,args.cache,args.native_output.resolve(),args.profile,args.expected_archive_sha256)
if __name__=='__main__':main()
