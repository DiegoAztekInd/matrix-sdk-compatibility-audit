#!/usr/bin/env python3
"""Reviewed SDK-only proposal. False clearance stops before downloads/execution."""
from pathlib import Path, PurePosixPath
import argparse, concurrent.futures, hashlib, json, os, platform, re, secrets
import shutil, signal, stat, struct, subprocess, sys, tarfile, time, urllib.request, zipfile
ROOT=Path(__file__).resolve().parents[1]
PINS=json.loads((ROOT/'pins.json').read_text())
WORK=ROOT/'.probe-work'
ALLOWED={'dl.google.com','download.visualstudio.microsoft.com','repo.maven.apache.org','github.com','release-assets.githubusercontent.com','objects.githubusercontent.com'}
def require(value,message):
 if not value:raise RuntimeError(message)
def digest(path,algorithm='sha256'):
 h=hashlib.new(algorithm)
 with path.open('rb') as f:
  while block:=f.read(1048576):h.update(block)
 return h.hexdigest()
def clearance(minimum_disk_bytes=20*1024**3):
 c=json.loads((ROOT/'REVIEW-CLEARANCE.json').read_text())
 for name in ['ownerExactPublicInventoryApproved','independentWorkflowClear','executionApproved','googleChecksumPolicyApproved','ephemeralRunnerKVMAndNetworkNamespaceApproved','androidSDKLicenseAccepted']:
  require(c.get(name) is True,'Review/Owner gate false: '+name)
 require(os.environ.get('GITHUB_REPOSITORY_ID')=='1519844091','Wrong repository')
 require(os.environ.get('GITHUB_REF')=='refs/heads/main','Main branch required')
 require(os.environ.get('GITHUB_EVENT_NAME')=='workflow_dispatch','Manual dispatch required')
 require(os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted','Hosted runner required')
 require(platform.system()=='Linux' and platform.machine()=='x86_64','Ubuntu x86_64 required')
 require(Path('/dev/kvm').is_char_device(),'KVM missing; no TCG fallback')
 require(shutil.disk_usage(ROOT).free>=minimum_disk_bytes,'Insufficient free disk reserve; no destructive cleanup')
 require(os.cpu_count()>=2,'At least2CPUs required')
 mem=int(next(x.split()[1] for x in Path('/proc/meminfo').read_text().splitlines() if x.startswith('MemAvailable:')))*1024
 require(mem>=4*1024**3,'At least4GiB available RAM required')
def check(path,record):
 require(path.is_file() and not path.is_symlink() and path.stat().st_nlink==1,'Unsafe/missing artifact')
 require(path.stat().st_size==record['bytes'] and digest(path)==record['sha256'],'Artifact size/hash mismatch: '+record['file'])
 if 'publishedSHA1' in record:require(digest(path,'sha1')==record['publishedSHA1'],'Google published SHA1 mismatch')
class HTTPSOnlyRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,req,fp,code,msg,headers,newurl):
  from urllib.parse import urlsplit
  u=urlsplit(newurl);require(u.scheme=='https' and u.hostname in ALLOWED and not u.username and not u.password,'Unapproved redirect')
  return super().redirect_request(req,fp,code,msg,headers,newurl)
def acquire(record):
 out=WORK/'downloads'/record['file'];opener=urllib.request.build_opener(HTTPSOnlyRedirect())
 require(record['url'].startswith('https://'),'HTTPS required')
 with opener.open(record['url'],timeout=90) as response,out.open('xb') as target:
  from urllib.parse import urlsplit
  require(urlsplit(response.url).hostname in ALLOWED,'Unapproved artifact host')
  count=0
  while block:=response.read(1048576):
   count+=len(block);require(count<=record['bytes'],'Oversize artifact');target.write(block)
 check(out,record)
 return out
def safe_parts(name):
 p=PurePosixPath(name);require(not p.is_absolute() and '..' not in p.parts and '\\' not in name,'Unsafe archive path')
 return p.parts
def unzip(archive,destination,prefix):
 require(not destination.exists(),'Destination must be new');destination.mkdir(parents=True)
 with zipfile.ZipFile(archive) as z:
  seen=set()
  for e in z.infolist():
   parts=safe_parts(e.filename);require(parts and parts[0]==prefix,'Unexpected ZIP root')
   if len(parts)==1:continue
   rel=Path(*parts[1:]);key=rel.as_posix().casefold();require(key not in seen,'Duplicate ZIP path');seen.add(key)
   mode=e.external_attr>>16;require(stat.S_IFMT(mode) in [0,stat.S_IFREG,stat.S_IFDIR],'ZIP links/devices denied')
   target=destination/rel
   if e.is_dir():target.mkdir(parents=True,exist_ok=True)
   else:
    target.parent.mkdir(parents=True,exist_ok=True)
    with z.open(e) as src,target.open('xb') as dst:shutil.copyfileobj(src,dst)
    target.chmod(0o755 if mode&0o111 else 0o644)
def untar(archive,destination):
 require(not destination.exists(),'Destination must be new');destination.mkdir()
 with tarfile.open(archive,'r:gz') as t:
  seen=set()
  for e in t:
   parts=safe_parts(e.name);require(parts and parts[0]=='jdk-17.0.21.1+2','Unexpected JDK root')
   if len(parts)==1:continue
   require(e.isdir() or e.isfile(),'JDK links/devices denied');rel=Path(*parts[1:]);require(str(rel) not in seen,'Duplicate JDK path');seen.add(str(rel));target=destination/rel
   if e.isdir():target.mkdir(parents=True,exist_ok=True)
   else:
    target.parent.mkdir(parents=True,exist_ok=True)
    with t.extractfile(e) as src,target.open('xb') as dst:shutil.copyfileobj(src,dst)
    target.chmod(0o755 if e.mode&0o111 else 0o644)
def clean_env():
 env=os.environ.copy()
 for k in ['JAVA_TOOL_OPTIONS','JDK_JAVA_OPTIONS','_JAVA_OPTIONS','JAVA_OPTS','GRADLE_OPTS','LD_PRELOAD','LD_LIBRARY_PATH']:env.pop(k,None)
 env.update({'JAVA_HOME':str(WORK/'jdk'),'ANDROID_HOME':str(WORK/'sdk'),'ANDROID_SDK_ROOT':str(WORK/'sdk'),'ANDROID_USER_HOME':str(WORK/'android-home'),'ANDROID_AVD_HOME':str(WORK/'avd'),'ANDROID_EMULATOR_HOME':str(WORK/'android-home')})
 return env
def run(label,args,env=None,timeout=600,input=None):
 r=subprocess.run([str(x) for x in args],cwd=WORK,env=env or clean_env(),input=input,capture_output=True,text=True,timeout=timeout)
 (WORK/(label+'.log')).write_text(r.stdout+'\n'+r.stderr)
 require(r.returncode==0,label+' failed; inspect temporary runner log')
 return r.stdout+'\n'+r.stderr
def verify_downloads():
 for record in PINS['archives']:check(WORK/'downloads'/record['file'],record)
def build():
 clearance();require(not WORK.exists(),'Fresh work directory required');(WORK/'downloads').mkdir(parents=True)
 with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:list(pool.map(acquire,PINS['archives']))
 verify_downloads()
 require(digest(ROOT/'keys/microsoft-openjdk-signing-key.asc')==PINS['microsoftPublicKeySHA256'],'JDK key changed')
 require(digest(ROOT/'keys/jdk17-linux.tar.gz.sig')==PINS['jdkSignatureSHA256'],'JDK signature changed')
 home=WORK/'gpg';home.mkdir(mode=0o700)
 run('jdk-public-keyring',['gpg','--homedir',home,'--batch','--no-autostart','--dearmor','--output',home/'public-keyring.gpg',ROOT/'keys/microsoft-openjdk-signing-key.asc'])
 verified=run('jdk-signature',['gpgv','--homedir',home,'--status-fd','1','--keyring',home/'public-keyring.gpg',ROOT/'keys/jdk17-linux.tar.gz.sig',WORK/'downloads/jdk17-linux.tar.gz'])
 require('[GNUPG:] VALIDSIG B602433384B8991302924D8235531D315B21C189 ' in verified,'Wrong JDK signer')
 require(not any(x in verified for x in ['[GNUPG:] BADSIG','[GNUPG:] ERRSIG','[GNUPG:] REVKEYSIG','[GNUPG:] EXPKEYSIG']),'Invalid JDK signature')
 untar(WORK/'downloads/jdk17-linux.tar.gz',WORK/'jdk')
 sdk=WORK/'sdk'
 specs=[('commandlinetools-linux-13114758_latest.zip','cmdline-tools','cmdline-tools/19.0'),('build-tools_r35_linux.zip','android-15','build-tools/35.0.0'),('platform-tools_r37.0.3-linux.zip','platform-tools','platform-tools'),('emulator-linux_x64-16970787.zip','emulator','emulator'),('platform-35_r02.zip','android-35','platforms/android-35'),('x86_64-ps16k-35_r05.zip','x86_64','system-images/android-35/google_apis_ps16k/x86_64')]
 for name,prefix,dest in specs:unzip(WORK/'downloads'/name,sdk/dest,prefix)
 require('Pkg.Revision=19.0' in (sdk/'cmdline-tools/19.0/source.properties').read_text(),'CLI19 required')
 # CLI19 cannot safely infer the16KiB image's composite tag from source.properties.
 # Install only exact independently validated localPackage metadata; no payload
 # or source.properties changes, guessed aliases or suppressed warnings.
 for item in PINS['localPackageMetadata']:
  source=ROOT/item['file'];check(source,item)
  target=sdk/item['target'];require(not target.exists(),'Preserve original package metadata')
  target.write_bytes(source.read_bytes())
 inputs=WORK/'inputs';inputs.mkdir();native=WORK/'native';native.mkdir()
 for item in PINS['runtimeJars']:
  source=WORK/'downloads'/item['file']
  if item['file'] in ['matrix-sdk-26.12.17-classes.jar','jna-5.18.1-classes.jar']:
   archive=WORK/'downloads'/('matrix-android-sdk.aar' if item['file'].startswith('matrix') else 'jna-5.18.1.aar')
   with zipfile.ZipFile(archive) as z:(inputs/item['file']).write_bytes(z.read('classes.jar'))
  else:shutil.copyfile(source,inputs/item['file'])
  check(inputs/item['file'],item)
 for item in PINS['nativeX86_64']:
  archive=WORK/'downloads'/('matrix-android-sdk.aar' if item['artifact']=='matrix' else 'jna-5.18.1.aar')
  with zipfile.ZipFile(archive) as z:
   target=native/Path(item['entry']).name;target.write_bytes(z.read(item['entry']));check(target,{**item,'file':target.name})
  elf=target.read_bytes();require(elf[:5]==b'\x7fELF\x02' and elf[5]==1,'Expected64bitLE ELF')
  offset=struct.unpack_from('<Q',elf,32)[0];size,count=struct.unpack_from('<HH',elf,54)
  for i in range(count):
   typ=struct.unpack_from('<I',elf,offset+i*size)[0]
   if typ==1:
    off,va=struct.unpack_from('<QQ',elf,offset+i*size+8);alignment=struct.unpack_from('<Q',elf,offset+i*size+48)[0]
    require(alignment>=16384 and off%16384==va%16384,'Native ELF not16KiB aligned')
 java=WORK/'jdk/bin/java';javac=WORK/'jdk/bin/javac';jar=WORK/'jdk/bin/jar';tools=sdk/'build-tools/35.0.0';android=sdk/'platforms/android-35/android.jar';env=clean_env()
 require('17.0.21.1' in run('jdk-version',[java,'-version'],env),'Wrong JDK')
 for sub in ['classes','dex','android-home','avd']:(WORK/sub).mkdir()
 jars=[inputs/x['file'] for x in PINS['runtimeJars']]
 verify_downloads();run('javac',[javac,'-proc:none','--release','8','-classpath',os.pathsep.join(map(str,[android]+jars)),'-d',WORK/'classes',ROOT/'probe/NativeProbeInstrumentation.java'],env)
 run('jar',[jar,'--create','--file',WORK/'probe.jar','-C',WORK/'classes','.'],env)
 verify_downloads();run('d8',[java,'-cp',tools/'lib/d8.jar','com.android.tools.r8.D8','--release','--min-api','24','--lib',android,'--output',WORK/'dex',WORK/'probe.jar',*jars],env)
 run('aapt2',[tools/'aapt2','link','-o',WORK/'base.apk','--manifest',ROOT/'probe/AndroidManifest.xml','-I',android,'--min-sdk-version','24','--target-sdk-version','35','--version-code','1','--version-name','SDKProbe'],env)
 with zipfile.ZipFile(WORK/'base.apk','a',compression=zipfile.ZIP_STORED) as z:
  for f in (WORK/'dex').glob('classes*.dex'):z.write(f,f.name)
  for f in native.glob('*.so'):z.write(f,'lib/x86_64/'+f.name)
  z.write(ROOT/'LICENSE-APACHE-2.0.txt','assets/licenses/APACHE-2.0.txt');z.write(ROOT/'THIRD-PARTY-NOTICES.txt','assets/licenses/THIRD-PARTY-NOTICES.txt')
  for artifact in list(inputs.glob('*.jar'))+[WORK/'downloads/matrix-android-sdk.aar',WORK/'downloads/jna-5.18.1.aar']:
   with zipfile.ZipFile(artifact) as original:
    for name in original.namelist():
     if not name.endswith('/') and any(s in Path(name).name.upper() for s in ['LICENSE','NOTICE']):
      safe_parts(name);z.writestr('assets/vendor-notices/'+artifact.name+'/'+name,original.read(name))
 run('zipalign',[tools/'zipalign','-P','16','-f','4',WORK/'base.apk',WORK/'aligned.apk'],env)
 env['PROBE_TEST_KEY_PASSWORD']=secrets.token_urlsafe(24)
 run('disposable-key',[WORK/'jdk/bin/keytool','-genkeypair','-keystore',WORK/'test-key.jks','-storepass:env','PROBE_TEST_KEY_PASSWORD','-keypass:env','PROBE_TEST_KEY_PASSWORD','-alias','probe','-keyalg','RSA','-keysize','2048','-validity','2','-dname','CN=Disposable SDK Probe','-storetype','JKS','-noprompt'],env)
 run('apksign',[java,'-jar',tools/'lib/apksigner.jar','sign','--ks',WORK/'test-key.jks','--ks-pass','env:PROBE_TEST_KEY_PASSWORD','--key-pass','env:PROBE_TEST_KEY_PASSWORD','--v4-signing-enabled','false','--out',WORK/'probe.apk',WORK/'aligned.apk'],env)
 env.pop('PROBE_TEST_KEY_PASSWORD',None)
 run('signature-check',[java,'-jar',tools/'lib/apksigner.jar','verify','--verbose',WORK/'probe.apk'],env)
 run('alignment-check',[tools/'zipalign','-c','-P','16','4',WORK/'probe.apk'],env)
 manifest=run('manifest-check',[tools/'aapt2','dump','badging',WORK/'probe.apk'],env)
 require('uses-permission:' not in manifest and 'org.example.matrixsdkprobe' in manifest,'Unexpected package/permissions')
 (WORK/'build-result.json').write_text(json.dumps({'sdkOnlyAPKCompiled':True,'runtimeExecuted':False,'apkSHA256':digest(WORK/'probe.apk'),'metadataInputs':21,'runtimeJars':7,'sdkRelease':'26.12.17'},indent=2)+'\n')
 print('SDK-only APK compiled with verified inputs; runtime not yet proven.')
def runtime(uid,gid,parent_netns):
 clearance(minimum_disk_bytes=6*1024**3)
 require(os.geteuid()==0 and uid>0 and gid>0,'Temporary runner network-namespace setup must start privileged')
 require(str(os.stat('/proc/self/ns/net').st_ino)!=parent_netns,'Network namespace isolation missing')
 subprocess.run(['/usr/sbin/ip','link','set','lo','up'],check=True)
 require(not subprocess.check_output(['/usr/sbin/ip','route','show','default']).strip(),'Unexpected outbound route')
 os.setgroups([]);os.setgid(gid);os.setuid(uid)
 verify_downloads();sdk=WORK/'sdk';env=clean_env();adb=sdk/'platform-tools/adb';emu=sdk/'emulator/emulator'
 require(os.access('/dev/kvm',os.R_OK|os.W_OK),'KVM access missing; no fallback')
 run('kvm-check',[emu,'-accel-check'],env)
 # CLI19 + verified Java17 only. No SDK installation, scripts or newer shim.
 listing=run('list-installed',[sdk/'cmdline-tools/19.0/bin/sdkmanager','--list_installed'],env)
 for package in ['build-tools;35.0.0','cmdline-tools;19.0','emulator','platform-tools','platforms;android-35','system-images;android-35;google_apis_ps16k;x86_64']:
  require(re.search(r'^\s*'+re.escape(package)+r'\s*\|',listing,re.MULTILINE) is not None,'Exact installed package missing: '+package)
 require(not any(w.lower() in listing.lower() for w in ['Warning:','Error:','marshalling','google_apis,page_size_16kb']),'SDK discovery warning/error; do not trust exit code alone')
 created=run('create-avd',[sdk/'cmdline-tools/19.0/bin/avdmanager','--verbose','create','avd','--force','--name','sdk16k','--package','system-images;android-35;google_apis_ps16k;x86_64','--device','pixel_2'],env,input='no\n')
 require(not any(w.lower() in created.lower() for w in ['Warning:','Error:','marshalling','must be installed']),'AVD creation warning/error')
 config={}
 for line in (WORK/'avd/sdk16k.avd/config.ini').read_text().splitlines():
  if '=' in line:
   key,value=line.split('=',1);config[key.strip()]=value.strip()
 require(config.get('image.sysdir.1','').replace(chr(92),'/').rstrip('/')=='system-images/android-35/google_apis_ps16k/x86_64','Wrong AVD system image')
 require(config.get('abi.type')=='x86_64' and config.get('tag.id')=='page_size_16kb','Wrong AVD ABI/tag')
 require(set(config.get('tag.ids','').split(','))=={'page_size_16kb','google_apis'},'Composite tags changed')
 log=(WORK/'emulator.log').open('w');proc=subprocess.Popen([str(emu),'-avd','sdk16k','-accel','on','-no-window','-no-audio','-no-boot-anim','-no-snapshot','-wipe-data','-gpu','swiftshader_indirect','-memory','2048','-cores','2'],cwd=WORK,env=env,stdout=log,stderr=subprocess.STDOUT)
 try:
  deadline=time.monotonic()+240
  while time.monotonic()<deadline:
   require(proc.poll() is None,'Emulator exited')
   r=subprocess.run([str(adb),'shell','getprop','sys.boot_completed'],capture_output=True,text=True,env=env,timeout=15)
   if r.returncode==0 and r.stdout.strip()=='1':break
   time.sleep(2)
  else:raise RuntimeError('Emulator boot timeout; no TCG retry')
  page=run('page-size',[adb,'shell','getconf','PAGE_SIZE'],env).strip();require(page=='16384','16KiB guest required')
  run('install-sdk-only',[adb,'install','-r','-t',WORK/'probe.apk'],env)
  result=run('instrumentation',[adb,'shell','am','instrument','-w','-r','org.example.matrixsdkprobe/org.example.matrixsdkprobe.NativeProbeInstrumentation'],env,timeout=120)
  require(re.search(r'INSTRUMENTATION_RESULT:\s*sdkProbe=PASS',result) is not None,'Native SDK constructor/release failed')
  require(re.search(r'INSTRUMENTATION_RESULT:\s*pageSize=16384',result) is not None,'Native page assertion missing')
  require(re.search(r'INSTRUMENTATION_CODE:\s*-1\s*$',result) is not None,'Instrumentation failed')
  (WORK/'runtime-result.json').write_text(json.dumps({'officialSDKConstructorAndReleasePassed':True,'pageSize':16384,'sdkRelease':'26.12.17','sdkSourceRevision':PINS['sdkSourceRevision'],'scope':'Generic SDK-only JNA/UniFFI load, not private Expo bridge/application/device acceptance','networkNamespaceIsolated':True,'kvmOnly':True},indent=2)+'\n')
  print((WORK/'runtime-result.json').read_text())
 finally:
  proc.terminate()
  try:proc.wait(timeout=15)
  except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=10)
  log.close()
if __name__=='__main__':
 parser=argparse.ArgumentParser();parser.add_argument('phase',choices=['build','runtime']);parser.add_argument('--uid',type=int);parser.add_argument('--gid',type=int);parser.add_argument('--parent-netns');args=parser.parse_args()
 if args.phase=='build':build()
 else:runtime(args.uid,args.gid,args.parent_netns)
