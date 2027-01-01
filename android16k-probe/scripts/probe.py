#!/usr/bin/env python3
"""Reviewed SDK-only proposal. False clearance stops before downloads/execution."""
from pathlib import Path, PurePosixPath
import argparse, concurrent.futures, errno, hashlib, json, math, os, platform, re, secrets, selectors, socket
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

# Local proposal only: initialize the isolated ADB server/key before emulator
# launch. This addresses an initialization race hypothesis, not a proven cause.
ADB_OVERRIDES=('ADB_SERVER_SOCKET','ADB_SERVER_PORT','ANDROID_ADB_SERVER_PORT','ADB_VENDOR_KEYS','ANDROID_SERIAL','ANDROID_ADB_LOG_PATH','ADB_TRACE')

def runtime_env():
 env=clean_env()
 require(not any(env.get(name) for name in ADB_OVERRIDES),'Unsupported inherited ADB override; no alternate server/key/log paths')
 env.pop('ANDROID_SDK_HOME',None)
 home=WORK/'.android'
 require(not home.exists() and not home.is_symlink(),'Fresh isolated ADB preferences required')
 home.mkdir(mode=0o700)
 # Linux ADB uses HOME/.android; SDK/emulator preferences explicitly bind to
 # that same directory. This is a process-local environment, never host state.
 env.update({'HOME':str(WORK),'ANDROID_USER_HOME':str(home),'ANDROID_EMULATOR_HOME':str(home)})
 return env

def validate_runtime_adb_env(adb,env):
 home=WORK/'.android'
 require(str(adb)==str(WORK/'sdk/platform-tools/adb'),'Pinned local ADB path required')
 require(not any(env.get(name) for name in ADB_OVERRIDES),'Unsupported inherited ADB override')
 require(all(env.get(name)==str(home) for name in ['ANDROID_USER_HOME','ANDROID_EMULATOR_HOME']),'ADB/emulator preference homes differ')
 require(env.get('HOME')==str(WORK) and 'ANDROID_SDK_HOME' not in env,'ADB HOME not isolated or deprecated SDK home present')
 require(home.is_dir() and not home.is_symlink() and home.resolve().parent==WORK.resolve(),'Unsafe isolated ADB home')
 return home

def start_runtime_adb(adb,env):
 home=validate_runtime_adb_env(adb,env)
 try:
  run('adb-start-server',[adb,'start-server'],env,timeout=15)
  # Metadata checks only: never read, hash, print or upload either key's bytes.
  for name in ['adbkey','adbkey.pub']:
   info=(home/name).lstat()
   require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and 100<=info.st_size<=65536,'ADB key material not safely ready before emulator')
   if name=='adbkey':require(stat.S_IMODE(info.st_mode)&0o077==0,'ADB private key permissions not isolated')
 except BaseException:
  cleanup=stop_runtime_adb(adb,env)
  emit_diagnostics({'reason':'runtime_failure','phase':'unknown','cleanup':cleanup})
  raise
 print('SDK_PROBE_ADB_READY '+json.dumps({'diagnosticOnly':True,'serverStartedBeforeEmulator':True,'isolatedHomeBound':True,'keyMetadataSafe':True,'initializationHypothesis':'unproven'},separators=(',',':')),flush=True)

def stop_runtime_adb(adb,env):
 result={'adbServerCleanupAttempted':False,'adbServerCleanupVerified':False,'adbServerListenerClosed':None,'adbServerCleanupExitCode':None,'adbServerCleanupOutcome':'invalid_context'}
 try:validate_runtime_adb_env(adb,env)
 except Exception:return result
 result['adbServerCleanupAttempted']=True
 try:
  r=subprocess.run([str(adb),'kill-server'],cwd=WORK,env=env,capture_output=True,timeout=5)
  result['adbServerCleanupExitCode']=r.returncode
  result['adbServerCleanupOutcome']='ok' if r.returncode==0 else 'exit_nonzero'
 except subprocess.TimeoutExpired:result['adbServerCleanupOutcome']='timeout'
 except Exception:result['adbServerCleanupOutcome']='unavailable'
 try:
  # No ADB command is sent by this single bounded check. It cannot auto-start
  # a server. The fixed loopback endpoint is in the already isolated namespace.
  with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
   s.settimeout(1);code=s.connect_ex(('127.0.0.1',5037))
  result['adbServerListenerClosed']=code in {errno.ECONNREFUSED,getattr(errno,'WSAECONNREFUSED',10061)}
 except Exception:result['adbServerListenerClosed']=None
 result['adbServerCleanupVerified']=result['adbServerCleanupOutcome']=='ok' and result['adbServerListenerClosed'] is True
 if result['adbServerCleanupOutcome']=='ok' and not result['adbServerCleanupVerified']:result['adbServerCleanupOutcome']='listener_unconfirmed'
 return result

# Diagnostics do not grant clearance or change runtime acceptance. Only fixed
# read-only ADB queries and two fixed runner logs are eligible; never dump the
# environment, logcat, all getprop values, keys, credentials or arbitrary files.
DIAG_ADB={
 'devices':('devices',),
 'state':('get-state',),
 'boot_completed':('shell','getprop','sys.boot_completed'),
 'boot_animation':('shell','getprop','init.svc.bootanim'),
 'guest_abi':('shell','getprop','ro.product.cpu.abi'),
 'guest_sdk':('shell','getprop','ro.build.version.sdk'),
 'guest_page_size':('shell','getconf','PAGE_SIZE'),
}
DIAG_READ_BYTES=65536
DIAG_COMMAND_BYTES=4096
DIAG_EXPORT_BYTES=8192
DIAG_REASONS={'success','boot_timeout','emulator_exit','runtime_failure','unclassified'}
DIAG_PHASES={'boot','page_size','install','instrumentation','complete','unknown'}
DIAG_OUTCOMES={'ok','exit_nonzero','timeout','output_limit','unavailable','budget_exhausted'}
DIAG_SIGNALS={
 'memory_error':r'(?i)out of memory|not enough memory|cannot allocate memory|insufficient memory',
 'kvm_error':r'(?i)kvm.{0,100}(?:permission denied|failed|not found|not supported)|(?:permission denied|failed).{0,100}kvm',
 'graphics_error':r'(?i)(?:failed|unable|cannot|error).{0,100}(?:vulkan|egl|opengl|gles|swiftshader)|(?:vulkan|egl|opengl|gles|swiftshader).{0,100}(?:failed|error|not found)',
 'qt_platform_error':r'(?i)could not (?:load|find) the qt platform plugin|no qt platform plugin',
 'native_crash':r'(?i)segmentation fault|fatal signal|panic:|abort trap',
 'adb_error':r'(?i)adb.{0,100}(?:offline|not found|failed|unable|refused)',
 'boot_mentioned':r'(?i)boot.{0,50}(?:completed|finished)',
}

def diagnostic_file(name):
 require(name in {'emulator.log','instrumentation.log'},'Diagnostic file not allowlisted')
 path=WORK/name
 try:
  before=path.lstat()
  if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1:return None,'unsafe_file',False
  fd=os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0))
  try:
   current=os.fstat(fd)
   if not stat.S_ISREG(current.st_mode) or current.st_nlink!=1 or (current.st_dev,current.st_ino)!=(before.st_dev,before.st_ino):return None,'unsafe_file',False
   os.lseek(fd,max(0,current.st_size-DIAG_READ_BYTES),os.SEEK_SET)
   raw=os.read(fd,DIAG_READ_BYTES)
   return raw,'ok',current.st_size>DIAG_READ_BYTES
  finally:os.close(fd)
 except FileNotFoundError:return None,'not_created',False
 except Exception:return None,'unavailable',False

def diagnostic_emulator_log():
 raw,outcome,truncated=diagnostic_file('emulator.log')
 result={'readOutcome':outcome,'bytesExamined':len(raw or b''),'tailTruncated':truncated,'lineLimitReached':False,'version':None,'graphicsBackend':None,'firstFailureSignal':None,'unclassifiedErrorLines':0,'signals':{key:0 for key in DIAG_SIGNALS}}
 if raw is None:return result
 lines=raw.decode('utf-8',errors='replace').splitlines();result['lineLimitReached']=len(lines)>256
 for line in lines[-256:]:
  version=re.search(r'Android emulator version\s+([0-9]{1,3}(?:\.[0-9]{1,8}){0,3})',line)
  if version:result['version']=version.group(1)
  backend=re.search(r'(?i)graphics backend:\s*(swiftshader_indirect|swiftshader|software|host|lavapipe|angle_indirect|gfxstream)\b',line)
  if backend:result['graphicsBackend']=backend.group(1).lower()
  matched=False
  for key,pattern in DIAG_SIGNALS.items():
   if re.search(pattern,line):
    matched=True;result['signals'][key]+=1
    if key!='boot_mentioned' and result['firstFailureSignal'] is None:result['firstFailureSignal']=key
  if not matched and re.search(r'(?i)\berror\b|\bfatal\b',line):result['unclassifiedErrorLines']+=1
 return result

def diagnostic_instrumentation():
 raw,outcome,truncated=diagnostic_file('instrumentation.log')
 result={'readOutcome':outcome,'tailTruncated':truncated,'sdkProbe':'missing','reportedPageSize':None,'resultCode':None}
 if raw is None:return result
 text=raw.decode('utf-8',errors='replace')
 match=re.search(r'INSTRUMENTATION_RESULT:\s*sdkProbe=(PASS|FAIL)\b',text)
 if match:result['sdkProbe']=match.group(1)
 match=re.search(r'INSTRUMENTATION_RESULT:\s*pageSize=([0-9]{1,6})\b',text)
 if match:result['reportedPageSize']=int(match.group(1))
 match=re.search(r'INSTRUMENTATION_CODE:\s*(-?[0-9]{1,5})\s*$',text)
 if match:result['resultCode']=int(match.group(1))
 return result

def diagnostic_adb(name,env,deadline):
 require(name in DIAG_ADB,'Diagnostic ADB query not allowlisted')
 budget=min(2.0,deadline-time.monotonic())
 if budget<=0:return b'',None,'budget_exhausted'
 child=None;selector=None
 # No shell, arbitrary argv or stdout file is accepted by this interface.
 data=bytearray();outcome='unavailable';code=None
 try:
  child=subprocess.Popen([str(WORK/'sdk/platform-tools/adb'),*DIAG_ADB[name]],cwd=WORK,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,start_new_session=True)
  os.set_blocking(child.stdout.fileno(),False);selector=selectors.DefaultSelector();selector.register(child.stdout,selectors.EVENT_READ)
  until=time.monotonic()+budget;outcome='ok'
  while True:
   remaining=until-time.monotonic()
   if remaining<=0:outcome='timeout';break
   if selector.select(min(0.1,remaining)):
    block=os.read(child.stdout.fileno(),min(512,DIAG_COMMAND_BYTES+1-len(data)))
    if not block:break
    data.extend(block)
    if len(data)>DIAG_COMMAND_BYTES:outcome='output_limit';break
   elif child.poll() is not None:break
  code=child.poll()
  if outcome=='ok' and code not in [None,0]:outcome='exit_nonzero'
 except Exception:outcome='unavailable'
 finally:
  if child is not None:
   try:
    if child.poll() is None:child.kill()
    code=child.wait(timeout=1)
   except Exception:outcome='unavailable'
   if child.stdout is not None:child.stdout.close()
  if selector is not None:selector.close()
 if outcome=='ok' and code!=0:outcome='exit_nonzero' if code is not None else 'unavailable'
 return bytes(data[:DIAG_COMMAND_BYTES]),code,outcome

def diagnostic_adb_value(name,raw):
 # Derived closed vocabulary/numeric facts only. Never echo adb stdout/stderr.
 text=raw[:DIAG_COMMAND_BYTES].decode('utf-8',errors='replace').strip()
 if name=='devices':
  counts={'emulatorCount':0,'deviceCount':0,'offlineCount':0,'unauthorizedCount':0,'unexpectedDeviceCount':0}
  for line in text.splitlines()[:64]:
   match=re.fullmatch(r'(emulator-[0-9]{4,5})\s+(device|offline|unauthorized)',line.strip())
   if match:counts['emulatorCount']+=1;counts[match.group(2)+'Count']+=1
   elif re.fullmatch(r'\S+\s+(?:device|offline|unauthorized)',line.strip()):counts['unexpectedDeviceCount']+=1
  return counts
 enums={'state':{'device','offline','unknown','unauthorized'},'boot_completed':{'0','1'},'boot_animation':{'running','stopped','restarting'},'guest_abi':{'x86_64','x86','arm64-v8a','armeabi-v7a'}}
 if name in enums:return text if text in enums[name] else 'empty' if not text else 'unrecognized'
 if name in {'guest_sdk','guest_page_size'}:return int(text) if re.fullmatch(r'[0-9]{1,6}',text) else None
 return None

def diagnostic_snapshot(proc,env,reason,phase,attempts,elapsed):
 result={'schema':1,'diagnosticOnly':True,'reason':reason,'phase':phase,'bootDeadlineSeconds':240,'bootAttempts':attempts,'bootElapsedSeconds':elapsed,
  'process':{'runningBeforeCleanup':proc.poll() is None,'returnCodeBeforeCleanup':proc.poll()},
  'isolation':{'networkNamespaceChecked':True,'noDefaultRouteChecked':True,'privilegeDropChecked':True,'kvmAccessChecked':True},
  'resources':{'cpuCount':os.cpu_count(),'memAvailableMiB':None,'diskFreeMiB':None},'adb':{},
  'emulatorLog':diagnostic_emulator_log(),'instrumentation':diagnostic_instrumentation()}
 try:
  text=Path('/proc/meminfo').read_text()
  match=re.search(r'^MemAvailable:\s+([0-9]{1,15})\s+kB$',text,re.MULTILINE)
  if match:result['resources']['memAvailableMiB']=int(match.group(1))//1024
  result['resources']['diskFreeMiB']=shutil.disk_usage(WORK).free//1048576
 except Exception:pass
 deadline=time.monotonic()+15
 for name in DIAG_ADB:
  raw,code,outcome=diagnostic_adb(name,env,deadline)
  result['adb'][name]={'outcome':outcome,'exitCode':code,'value':diagnostic_adb_value(name,raw)}
 return result

def _diag_number(value,limit=2**53):
 if type(value) is int:return value if abs(value)<=limit else None
 if type(value) is float:return value if math.isfinite(value) and abs(value)<=limit else None
 return None
def _diag_bool(value):return value if type(value) is bool else None
def _diag_enum(value,allowed):return value if type(value) is str and value in allowed else None
def _diag_map(value):return value if type(value) is dict else {}

def diagnostic_projection(record):
 # Re-project even our own internal record. Unknown keys/free-form values can
 # never become exported evidence, workflow commands or secret-bearing text.
 r=_diag_map(record);p=_diag_map(r.get('process'));iso=_diag_map(r.get('isolation'));res=_diag_map(r.get('resources'));cleanup=_diag_map(r.get('cleanup'))
 out={'schema':1,'diagnosticOnly':True,'reason':_diag_enum(r.get('reason'),DIAG_REASONS),'phase':_diag_enum(r.get('phase'),DIAG_PHASES),'bootDeadlineSeconds':240,
  'bootAttempts':_diag_number(r.get('bootAttempts'),10000),'bootElapsedSeconds':_diag_number(r.get('bootElapsedSeconds'),3600),
  'process':{k:(_diag_bool(p.get(k)) if k=='runningBeforeCleanup' else _diag_number(p.get(k),65536)) for k in ['runningBeforeCleanup','returnCodeBeforeCleanup']},
  'isolation':{k:_diag_bool(iso.get(k)) for k in ['networkNamespaceChecked','noDefaultRouteChecked','privilegeDropChecked','kvmAccessChecked']},
  'resources':{k:_diag_number(res.get(k),2**40) for k in ['cpuCount','memAvailableMiB','diskFreeMiB']},'adb':{},
  'cleanup':{k:(_diag_number(cleanup.get(k),65536) if k=='processReturnCode' else _diag_bool(cleanup.get(k))) for k in ['terminateRequested','killRequired','processExited','processReturnCode','cleanupException','logClosed']}}
 for k in ['adbServerCleanupAttempted','adbServerCleanupVerified','adbServerListenerClosed']:out['cleanup'][k]=_diag_bool(cleanup.get(k))
 out['cleanup']['adbServerCleanupExitCode']=_diag_number(cleanup.get('adbServerCleanupExitCode'),65536)
 out['cleanup']['adbServerCleanupOutcome']=_diag_enum(cleanup.get('adbServerCleanupOutcome'),{'not_attempted','invalid_context','ok','exit_nonzero','timeout','unavailable','listener_unconfirmed'})
 for name in DIAG_ADB:
  v=_diag_map(_diag_map(r.get('adb')).get(name));value=v.get('value')
  if name=='devices':value={k:_diag_number(_diag_map(value).get(k),64) for k in ['emulatorCount','deviceCount','offlineCount','unauthorizedCount','unexpectedDeviceCount']}
  elif name in {'guest_sdk','guest_page_size'}:value=_diag_number(value,1000000)
  else:value=_diag_enum(value,{'device','offline','unknown','unauthorized','0','1','running','stopped','restarting','x86_64','x86','arm64-v8a','armeabi-v7a','empty','unrecognized'})
  out['adb'][name]={'outcome':_diag_enum(v.get('outcome'),DIAG_OUTCOMES),'exitCode':_diag_number(v.get('exitCode'),65536),'value':value}
 log=_diag_map(r.get('emulatorLog'));version=log.get('version')
 out['emulatorLog']={'readOutcome':_diag_enum(log.get('readOutcome'),{'ok','unsafe_file','unavailable','not_created'}),'bytesExamined':_diag_number(log.get('bytesExamined'),DIAG_READ_BYTES),
  'tailTruncated':_diag_bool(log.get('tailTruncated')),'lineLimitReached':_diag_bool(log.get('lineLimitReached')),
  'version':version if type(version) is str and re.fullmatch(r'[0-9]{1,3}(?:\.[0-9]{1,8}){0,3}',version) else None,
  'graphicsBackend':_diag_enum(log.get('graphicsBackend'),{'swiftshader_indirect','swiftshader','software','host','lavapipe','angle_indirect','gfxstream'}),
  'firstFailureSignal':_diag_enum(log.get('firstFailureSignal'),set(DIAG_SIGNALS)),'unclassifiedErrorLines':_diag_number(log.get('unclassifiedErrorLines'),256),
  'signals':{k:_diag_number(_diag_map(log.get('signals')).get(k),256) for k in DIAG_SIGNALS}}
 ins=_diag_map(r.get('instrumentation'))
 out['instrumentation']={'readOutcome':_diag_enum(ins.get('readOutcome'),{'ok','unsafe_file','unavailable','not_created'}),'tailTruncated':_diag_bool(ins.get('tailTruncated')),
  'sdkProbe':_diag_enum(ins.get('sdkProbe'),{'PASS','FAIL','missing'}),'reportedPageSize':_diag_number(ins.get('reportedPageSize'),1000000),'resultCode':_diag_number(ins.get('resultCode'),65536)}
 return out

def emit_diagnostics(record):
 try:
  text=json.dumps(diagnostic_projection(record),sort_keys=True,ensure_ascii=True,separators=(',',':'))
  if len(text.encode('utf-8'))>DIAG_EXPORT_BYTES:text=json.dumps({'schema':1,'diagnosticOnly':True,'diagnosticsOverLimit':True})
  print('SDK_PROBE_DIAGNOSTICS '+text,flush=True)
 except Exception:pass # Diagnostics must never mask the original failure.

def emit_boot_poll(attempt,elapsed,boot,devices):
 # Every normal240s/2s boot poll fits under the hard128-record export ceiling.
 # Evidence is diagnostic only; the original boot condition remains authoritative.
 if type(attempt) is not int or not 1<=attempt<=128:return
 try:
  stdout=boot.stdout[:4096] if type(boot.stdout) is str else ''
  stderr=boot.stderr[:4096] if type(boot.stderr) is str else ''
  text=(stdout+'\n'+stderr).lower()
  state='unknown'
  if 'unauthorized' in text:state='unauthorized'
  elif 'offline' in text:state='offline'
  elif 'no devices/emulators found' in text or 'device not found' in text:state='no_device'
  elif 'more than one device' in text:state='multiple_devices'
  elif 'cannot connect' in text or 'connection refused' in text or 'failed to connect' in text:state='unavailable'
  elif boot.returncode==0:state='device'
  d=diagnostic_projection({'adb':{'devices':devices}})['adb']['devices']
  record={'diagnosticOnly':True,'attempt':attempt,'elapsedSeconds':_diag_number(elapsed,3600),
   'bootQueryExitCode':_diag_number(boot.returncode,65536),'bootProperty':stdout.strip() if stdout.strip() in {'0','1'} else 'empty' if not stdout.strip() else 'unrecognized',
   'transportState':state,'devices':d}
  text=json.dumps(record,sort_keys=True,ensure_ascii=True,separators=(',',':'))
  if len(text.encode())>1024:text=json.dumps({'diagnosticOnly':True,'attempt':attempt,'pollEvidenceOverLimit':True})
  print('SDK_PROBE_BOOT_POLL '+text,flush=True)
 except Exception:pass

def cleanup_emulator(proc,log,diagnostic,adb=None,env=None):
 # Preserve R04 terminate/wait15/kill/wait10 semantics and exception propagation.
 cleanup={'terminateRequested':False,'killRequired':False,'processExited':False,'processReturnCode':None,'cleanupException':False,'logClosed':False,
  'adbServerCleanupAttempted':False,'adbServerCleanupVerified':False,'adbServerListenerClosed':None,'adbServerCleanupExitCode':None,'adbServerCleanupOutcome':'not_attempted'}
 try:
  cleanup['terminateRequested']=True;proc.terminate()
  try:proc.wait(timeout=15)
  except subprocess.TimeoutExpired:cleanup['killRequired']=True;proc.kill();proc.wait(timeout=10)
 except BaseException:
  cleanup['cleanupException']=True;raise
 finally:
  cleanup['processExited']=proc.poll() is not None;cleanup['processReturnCode']=proc.poll()
  try:log.close()
  except BaseException:cleanup['cleanupException']=True;raise
  finally:
   cleanup['logClosed']=log.closed
   if adb is not None or env is not None:
    cleanup.update(stop_runtime_adb(adb,env))
    if not cleanup['adbServerCleanupVerified']:cleanup['cleanupException']=True
   diagnostic['cleanup']=cleanup;emit_diagnostics(diagnostic)
   if (adb is not None or env is not None) and not cleanup['adbServerCleanupVerified'] and sys.exc_info()[0] is None:raise RuntimeError('Isolated ADB cleanup not confirmed')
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
 verify_downloads();sdk=WORK/'sdk';env=runtime_env();adb=sdk/'platform-tools/adb';emu=sdk/'emulator/emulator'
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
 start_runtime_adb(adb,env)
 log=(WORK/'emulator.log').open('w');proc=subprocess.Popen([str(emu),'-avd','sdk16k','-accel','on','-no-window','-no-audio','-no-boot-anim','-no-snapshot','-wipe-data','-gpu','swiftshader_indirect','-memory','2048','-cores','2'],cwd=WORK,env=env,stdout=log,stderr=subprocess.STDOUT)
 diagnostic_reason='runtime_failure';diagnostic_phase='boot';boot_attempts=0;boot_started=time.monotonic();boot_elapsed=None
 try:
  deadline=time.monotonic()+240
  while time.monotonic()<deadline:
   require(proc.poll() is None,'Emulator exited')
   boot_attempts+=1
   r=subprocess.run([str(adb),'shell','getprop','sys.boot_completed'],capture_output=True,text=True,env=env,timeout=15)
   try:
    raw,code,outcome=diagnostic_adb('devices',env,min(deadline,time.monotonic()+1.0))
    devices={'outcome':outcome,'exitCode':code,'value':diagnostic_adb_value('devices',raw)}
   except Exception:devices={'outcome':'unavailable','exitCode':None,'value':None}
   emit_boot_poll(boot_attempts,time.monotonic()-boot_started,r,devices)
   if r.returncode==0 and r.stdout.strip()=='1':break
   time.sleep(2)
  else:raise RuntimeError('Emulator boot timeout; no TCG retry')
  boot_elapsed=time.monotonic()-boot_started
  diagnostic_phase='page_size'
  page=run('page-size',[adb,'shell','getconf','PAGE_SIZE'],env).strip();require(page=='16384','16KiB guest required')
  diagnostic_phase='install'
  run('install-sdk-only',[adb,'install','-r','-t',WORK/'probe.apk'],env)
  diagnostic_phase='instrumentation'
  result=run('instrumentation',[adb,'shell','am','instrument','-w','-r','org.example.matrixsdkprobe/org.example.matrixsdkprobe.NativeProbeInstrumentation'],env,timeout=120)
  require(re.search(r'INSTRUMENTATION_RESULT:\s*sdkProbe=PASS',result) is not None,'Native SDK constructor/release failed')
  require(re.search(r'INSTRUMENTATION_RESULT:\s*pageSize=16384',result) is not None,'Native page assertion missing')
  require(re.search(r'INSTRUMENTATION_CODE:\s*-1\s*$',result) is not None,'Instrumentation failed')
  (WORK/'runtime-result.json').write_text(json.dumps({'officialSDKConstructorAndReleasePassed':True,'pageSize':16384,'sdkRelease':'26.12.17','sdkSourceRevision':PINS['sdkSourceRevision'],'scope':'Generic SDK-only JNA/UniFFI load, not private Expo bridge/application/device acceptance','networkNamespaceIsolated':True,'kvmOnly':True},indent=2)+'\n')
  print((WORK/'runtime-result.json').read_text())
  diagnostic_reason='success';diagnostic_phase='complete'
 except BaseException as error:
  if type(error) is RuntimeError and str(error)=='Emulator boot timeout; no TCG retry':diagnostic_reason='boot_timeout'
  elif type(error) is RuntimeError and str(error)=='Emulator exited':diagnostic_reason='emulator_exit'
  raise
 finally:
  # The 240s boot deadline and all acceptance assertions above are unchanged.
  # A15s read-only collection budget follows (plus at most1s final diagnostic
  # client cleanup); never retry boot/SDK or change the acceptance deadline.
  if boot_elapsed is None:boot_elapsed=time.monotonic()-boot_started
  diagnostic={'reason':diagnostic_reason,'phase':diagnostic_phase,'bootAttempts':boot_attempts,'bootElapsedSeconds':boot_elapsed}
  try:
   try:
    log.flush();diagnostic=diagnostic_snapshot(proc,env,diagnostic_reason,diagnostic_phase,boot_attempts,boot_elapsed)
   except Exception:pass
  finally:
   cleanup_emulator(proc,log,diagnostic,adb,env)
if __name__=='__main__':
 parser=argparse.ArgumentParser();parser.add_argument('phase',choices=['build','runtime']);parser.add_argument('--uid',type=int);parser.add_argument('--gid',type=int);parser.add_argument('--parent-netns');args=parser.parse_args()
 if args.phase=='build':build()
 else:runtime(args.uid,args.gid,args.parent_netns)
