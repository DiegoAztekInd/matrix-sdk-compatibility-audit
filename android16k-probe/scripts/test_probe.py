from pathlib import Path
import importlib.util, tempfile, unittest, zipfile, io, tarfile, hashlib, json, ast, contextlib, stat
from unittest import mock
from types import SimpleNamespace
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('probe',HERE/'probe.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Safety(unittest.TestCase):
 def test_default_flags_closed(self):
  original=m.ROOT
  with tempfile.TemporaryDirectory() as directory:
   try:
    m.ROOT=Path(directory)
    (m.ROOT/'REVIEW-CLEARANCE.json').write_text(json.dumps({'ownerExactPublicInventoryApproved':False}))
    with self.assertRaisesRegex(RuntimeError,'gate false'):m.clearance()
   finally:m.ROOT=original
 def test_parent_traversal_rejected(self):
  with self.assertRaises(RuntimeError):m.safe_parts('../bad')
 def test_absolute_rejected(self):
  with self.assertRaises(RuntimeError):m.safe_parts('/bad')
 def test_backslash_rejected(self):
  with self.assertRaises(RuntimeError):m.safe_parts('root\\bad')
 def test_valid_relative(self):self.assertEqual(m.safe_parts('root/bin/tool'),('root','bin','tool'))
 def test_hash_tamper_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'x';p.write_bytes(b'changed')
   with self.assertRaises(RuntimeError):m.check(p,{'file':'x','bytes':7,'sha256':'0'*64})
 def test_zip_symlink_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   z=Path(d)/'x.zip';i=zipfile.ZipInfo('root/link');i.external_attr=0o120777<<16
   with zipfile.ZipFile(z,'w') as out:out.writestr(i,'../outside')
   with self.assertRaises(RuntimeError):m.unzip(z,Path(d)/'out','root')
 def test_zip_duplicate_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   z=Path(d)/'x.zip'
   with zipfile.ZipFile(z,'w') as out:out.writestr('root/A','1');out.writestr('root/a','2')
   with self.assertRaises(RuntimeError):m.unzip(z,Path(d)/'out','root')
 def test_tar_link_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   z=Path(d)/'x.tar.gz'
   with tarfile.open(z,'w:gz') as out:
    i=tarfile.TarInfo('jdk-17.0.21.1+2/link');i.type=tarfile.SYMTYPE;i.linkname='/outside';out.addfile(i)
   with self.assertRaises(RuntimeError):m.untar(z,Path(d)/'out')
 def test_manifest_no_permissions(self):
  self.assertNotIn('uses-permission',(m.ROOT/'probe/AndroidManifest.xml').read_text())
 def test_runtime_input_counts(self):
  self.assertEqual(m.PINS['reviewedDependencyMetadataCount'],21);self.assertEqual(len(m.PINS['runtimeJars']),7);self.assertEqual(len(m.PINS['nativeX86_64']),2)
 def test_fixed_google_pins(self):
  for p in m.PINS['archives']:
   self.assertEqual(len(p['sha256']),64)
   if p['kind']=='google':self.assertEqual(len(p['publishedSHA1']),40)
 def test_three_exact_metadata_files(self):
  from xml.dom import minidom
  self.assertEqual(len(m.PINS['localPackageMetadata']),3)
  for item in m.PINS['localPackageMetadata']:
   f=m.ROOT/item['file'];m.check(f,item)
   doc=minidom.parse(str(f));local=doc.getElementsByTagName('localPackage')
   self.assertEqual(len(local),1);self.assertEqual(local[0].getAttribute('path'),item['officialPackageId'])
   self.assertEqual(len(local[0].getElementsByTagName('archives')),0)
   self.assertEqual(len(local[0].getElementsByTagName('channelRef')),0)
 def test_package_warning_checks(self):
  s=(HERE/'probe.py').read_text();self.assertIn('do not trust exit code alone',s);self.assertIn("config.get('tag.id')=='page_size_16kb'",s)
 def test_no_plugin_installer(self):
  s=(HERE/'probe.py').read_text();self.assertNotIn('sdkmanager --install',s);self.assertNotIn('pip install',s)
 def test_no_tcg_fallback(self):
  s=(HERE/'probe.py').read_text();self.assertIn("'-accel','on'",s);self.assertNotIn("'-accel','off'",s)
 def test_exact_source_syntax(self):ast.parse((HERE/'probe.py').read_text())

class Diagnostics(unittest.TestCase):
 def test_runtime_gate_blocks_before_any_diagnostics_or_execution(self):
  with mock.patch.object(m,'clearance',side_effect=RuntimeError('Review/Owner gate false')),mock.patch.object(m,'diagnostic_snapshot') as diag,mock.patch.object(m.subprocess,'Popen') as popen:
   with self.assertRaisesRegex(RuntimeError,'gate false'):m.runtime(1000,1000,'1')
   diag.assert_not_called();popen.assert_not_called()
 def test_unknown_adb_query_never_executes(self):
  with mock.patch.object(m.subprocess,'Popen') as popen:
   with self.assertRaisesRegex(RuntimeError,'not allowlisted'):m.diagnostic_adb('logcat',{},m.time.monotonic()+1)
   popen.assert_not_called()
 def test_exhausted_budget_never_executes(self):
  with mock.patch.object(m.subprocess,'Popen') as popen:
   raw,code,outcome=m.diagnostic_adb('devices',{},m.time.monotonic()-1)
   self.assertEqual((raw,code,outcome),(b'',None,'budget_exhausted'));popen.assert_not_called()
 def test_arbitrary_files_never_opened(self):
  with mock.patch.object(m.os,'open') as opening:
   with self.assertRaisesRegex(RuntimeError,'not allowlisted'):m.diagnostic_file('../test-key.jks')
   with self.assertRaisesRegex(RuntimeError,'not allowlisted'):m.diagnostic_file('jdk-signature.log')
   opening.assert_not_called()
 def test_allowlisted_log_tail_is_actually_byte_bounded(self):
  with tempfile.TemporaryDirectory() as d,mock.patch.object(m,'WORK',Path(d)):
   (Path(d)/'emulator.log').write_bytes(b'not exported\n'*10000)
   raw,outcome,truncated=m.diagnostic_file('emulator.log')
   self.assertEqual(outcome,'ok');self.assertTrue(truncated);self.assertEqual(len(raw),m.DIAG_READ_BYTES)
 def test_link_or_multiple_link_metadata_is_rejected_before_open(self):
  for mode,links in [(stat.S_IFLNK|0o777,1),(stat.S_IFREG|0o600,2)]:
   with mock.patch.object(m.Path,'lstat',return_value=SimpleNamespace(st_mode=mode,st_nlink=links)),mock.patch.object(m.os,'open') as opening:
    self.assertEqual(m.diagnostic_file('emulator.log')[1],'unsafe_file');opening.assert_not_called()
 def test_file_identity_swap_is_rejected_before_read(self):
  with tempfile.TemporaryDirectory() as d,mock.patch.object(m,'WORK',Path(d)):
   (Path(d)/'emulator.log').write_text('fictional-secret')
   with mock.patch.object(m.os,'fstat',return_value=SimpleNamespace(st_mode=stat.S_IFREG,st_nlink=1,st_dev=-1,st_ino=-1)),mock.patch.object(m.os,'read') as reading:
    self.assertEqual(m.diagnostic_file('emulator.log')[1],'unsafe_file');reading.assert_not_called()
 def test_log_exports_only_numeric_or_closed_vocabulary_signals(self):
  with tempfile.TemporaryDirectory() as d,mock.patch.object(m,'WORK',Path(d)):
   secret='fictional-password-access-token-private-key'
   (Path(d)/'emulator.log').write_text('INFO Android emulator version 37.1.1\nGraphics backend: swiftshader_indirect\nERROR '+secret+'\nERROR failed to initialize Vulkan\n')
   result=m.diagnostic_emulator_log();text=json.dumps(result)
   self.assertEqual(result['version'],'37.1.1');self.assertEqual(result['graphicsBackend'],'swiftshader_indirect')
   self.assertEqual(result['signals']['graphics_error'],1);self.assertNotIn(secret,text);self.assertNotIn('initialize Vulkan',text)
 def test_untrusted_nested_fields_and_workflow_commands_cannot_export(self):
  secret='fictional-sensitive-token'
  record={'reason':'::error::'+secret,'phase':secret,'environment':{'TOKEN':secret},'diagnosticOnly':False,
   'cleanup':{'processExited':secret,'sdkReleasePassed':True},'emulatorLog':{'version':secret,'signals':{'unknown':secret}},
   'adb':{'state':{'outcome':secret,'value':secret},'logcat':{'value':secret}}}
  projected=m.diagnostic_projection(record);text=json.dumps(projected)
  self.assertTrue(projected['diagnosticOnly']);self.assertNotIn(secret,text);self.assertNotIn('::error::',text)
  self.assertNotIn('environment',text);self.assertNotIn('sdkReleasePassed',text);self.assertNotIn('logcat',text)
 def test_export_is_bounded_for_oversize_strings_numbers_and_collections(self):
  record={'reason':'x'*1000000,'bootAttempts':2**100000,'bootElapsedSeconds':float('inf'),
   'adb':{'devices':{'value':{'deviceCount':'x'*1000000}}},'emulatorLog':{'version':'x'*1000000,'signals':{'native_crash':2**100000}},'unknown':['x']*100000}
  output=io.StringIO()
  with contextlib.redirect_stdout(output):m.emit_diagnostics(record)
  encoded=output.getvalue().encode();self.assertLessEqual(len(encoded),m.DIAG_EXPORT_BYTES+len('SDK_PROBE_DIAGNOSTICS \n'))
  projected=json.loads(output.getvalue().split(' ',1)[1]);self.assertIsNone(projected['bootAttempts']);self.assertIsNone(projected['bootElapsedSeconds'])
 def test_diagnostic_report_can_never_mint_sdk_acceptance(self):
  output=io.StringIO()
  with contextlib.redirect_stdout(output):m.emit_diagnostics({'officialSDKConstructorAndReleasePassed':True,'pageSize':16384,'diagnosticOnly':False,'reason':'boot_timeout'})
  text=output.getvalue();self.assertNotIn('officialSDKConstructorAndReleasePassed',text)
  self.assertNotIn('"pageSize"',text);self.assertTrue(json.loads(text.split(' ',1)[1])['diagnosticOnly'])
 def test_adb_values_drop_serials_secrets_paths_and_unbounded_numbers(self):
  secret=b'fictional-secret-token'
  for name in m.DIAG_ADB:self.assertNotIn(secret.decode(),json.dumps(m.diagnostic_adb_value(name,secret)))
  counts=m.diagnostic_adb_value('devices',b'List of devices attached\nemulator-5554 offline\nprivate-serial device\n')
  self.assertEqual(counts['emulatorCount'],1);self.assertEqual(counts['offlineCount'],1);self.assertEqual(counts['unexpectedDeviceCount'],1)
  self.assertNotIn('private-serial',json.dumps(counts));self.assertIsNone(m.diagnostic_adb_value('guest_sdk',b'99999999999999'))
 def capture_fixture(self):
  pipe=SimpleNamespace(fileno=lambda:99,close=mock.Mock());child=SimpleNamespace(stdout=pipe)
  child.poll=mock.Mock(return_value=None);child.kill=mock.Mock();child.wait=mock.Mock(return_value=-9)
  selector=mock.Mock();selector.select.return_value=[(None,None)]
  return child,selector
 def test_adb_output_reader_caps_bytes_and_uses_exact_argv_without_shell(self):
  child,selector=self.capture_fixture()
  with mock.patch.object(m.subprocess,'Popen',return_value=child) as popen,mock.patch.object(m.os,'set_blocking'),mock.patch.object(m.os,'read',side_effect=lambda fd,n:b'x'*n),mock.patch.object(m.selectors,'DefaultSelector',return_value=selector):
   raw,code,outcome=m.diagnostic_adb('devices',{},m.time.monotonic()+10)
  self.assertEqual(len(raw),m.DIAG_COMMAND_BYTES);self.assertEqual(outcome,'output_limit');child.kill.assert_called_once();child.stdout.close.assert_called_once()
  self.assertEqual(popen.call_args.args[0],[str(m.WORK/'sdk/platform-tools/adb'),'devices']);self.assertNotIn('shell',popen.call_args.kwargs)
 def test_adb_deadline_kills_only_its_diagnostic_client(self):
  child,selector=self.capture_fixture()
  with mock.patch.object(m.subprocess,'Popen',return_value=child),mock.patch.object(m.os,'set_blocking'),mock.patch.object(m.selectors,'DefaultSelector',return_value=selector),mock.patch.object(m.time,'monotonic',side_effect=[0,0,3]):
   raw,code,outcome=m.diagnostic_adb('state',{},10)
  self.assertEqual((raw,outcome),(b'','timeout'));child.kill.assert_called_once();child.wait.assert_called_once_with(timeout=1)
 def cleanup_fixture(self,forced=False,broken=False):
  calls=[];state={'code':None,'waits':0}
  def wait(timeout):
   calls.append(('wait',timeout));state['waits']+=1
   if broken:raise RuntimeError('fictional-cleanup-failure')
   if forced and state['waits']==1:raise m.subprocess.TimeoutExpired('fixture',timeout)
   state['code']=-9 if forced else 0;return state['code']
  proc=SimpleNamespace(terminate=lambda:calls.append(('terminate',)),kill=lambda:calls.append(('kill',)),wait=wait,poll=lambda:state['code'])
  return proc,calls
 def test_cleanup_proof_matches_original_normal_termination(self):
  proc,calls=self.cleanup_fixture();log=io.StringIO();output=io.StringIO()
  with contextlib.redirect_stdout(output):m.cleanup_emulator(proc,log,{'reason':'boot_timeout','phase':'boot'})
  result=json.loads(output.getvalue().split(' ',1)[1])
  self.assertEqual(calls,[('terminate',),('wait',15)]);self.assertTrue(log.closed)
  self.assertTrue(result['cleanup']['processExited']);self.assertFalse(result['cleanup']['killRequired']);self.assertFalse(result['cleanup']['adbServerCleanupVerified'])
 def test_cleanup_proof_preserves_forced_kill_and_original_timeouts(self):
  proc,calls=self.cleanup_fixture(forced=True);output=io.StringIO()
  with contextlib.redirect_stdout(output):m.cleanup_emulator(proc,io.StringIO(),{'reason':'boot_timeout'})
  self.assertEqual(calls,[('terminate',),('wait',15),('kill',),('wait',10)])
  result=json.loads(output.getvalue().split(' ',1)[1]);self.assertTrue(result['cleanup']['killRequired']);self.assertEqual(result['cleanup']['processReturnCode'],-9)
 def test_cleanup_failure_remains_failure_and_still_closes_log(self):
  proc,calls=self.cleanup_fixture(broken=True);log=io.StringIO();output=io.StringIO()
  with contextlib.redirect_stdout(output):
   with self.assertRaisesRegex(RuntimeError,'fictional-cleanup-failure'):m.cleanup_emulator(proc,log,{'reason':'runtime_failure'})
  result=json.loads(output.getvalue().split(' ',1)[1]);self.assertTrue(result['cleanup']['cleanupException']);self.assertFalse(result['cleanup']['processExited']);self.assertTrue(log.closed)
 def test_instrumentation_extracts_only_existing_assertion_facts_without_raw_text(self):
  with tempfile.TemporaryDirectory() as d,mock.patch.object(m,'WORK',Path(d)):
   (Path(d)/'instrumentation.log').write_text('fictional-secret\nINSTRUMENTATION_RESULT: sdkProbe=PASS\nINSTRUMENTATION_RESULT: pageSize=16384\nINSTRUMENTATION_CODE: -1\n')
   result=m.diagnostic_instrumentation();self.assertEqual(result['sdkProbe'],'PASS');self.assertEqual(result['reportedPageSize'],16384);self.assertEqual(result['resultCode'],-1)
   self.assertNotIn('fictional-secret',json.dumps(result))
class AdbStartup(unittest.TestCase):
 def test_runtime_homes_are_process_local_and_consistent(self):
  with tempfile.TemporaryDirectory() as d,mock.patch.object(m,'WORK',Path(d)),mock.patch.dict(m.os.environ,{},clear=True):
   before=dict(m.os.environ);env=m.runtime_env()
   self.assertEqual(dict(m.os.environ),before);self.assertEqual(env['HOME'],d);self.assertNotIn('ANDROID_SDK_HOME',env)
   self.assertEqual(env['ANDROID_USER_HOME'],str(Path(d)/'.android'));self.assertEqual(env['ANDROID_EMULATOR_HOME'],env['ANDROID_USER_HOME'])
   self.assertTrue((Path(d)/'.android').is_dir());self.assertEqual(env['ANDROID_AVD_HOME'],str(Path(d)/'avd'))
 def test_inherited_adb_overrides_fail_before_creating_home(self):
  for name in m.ADB_OVERRIDES:
   with tempfile.TemporaryDirectory() as d,mock.patch.object(m,'WORK',Path(d)),mock.patch.dict(m.os.environ,{name:'fictional-sensitive-value'},clear=True):
    with self.assertRaisesRegex(RuntimeError,'Unsupported inherited ADB override'):m.runtime_env()
    self.assertFalse((Path(d)/'.android').exists())
 def test_existing_home_fails_closed_instead_of_reusing_keys(self):
  with tempfile.TemporaryDirectory() as d,mock.patch.object(m,'WORK',Path(d)),mock.patch.dict(m.os.environ,{},clear=True):
   m.runtime_env()
   with self.assertRaisesRegex(RuntimeError,'Fresh isolated ADB preferences'):m.runtime_env()
 def env_fixture(self,d):
  home=Path(d)/'.android';home.mkdir()
  return {'HOME':str(Path(d)),'ANDROID_USER_HOME':str(home),'ANDROID_EMULATOR_HOME':str(home)}
 def metadata(self,events,mode=0o600,size=256):
  original=Path.lstat
  def inspect(path,*args,**kwargs):
   if path.name in ['adbkey','adbkey.pub']:
    events.append('metadata:'+path.name);return SimpleNamespace(st_mode=stat.S_IFREG|mode,st_nlink=1,st_size=size)
   return original(path,*args,**kwargs)
  return inspect
 def test_wrong_home_binding_fails_before_start(self):
  with tempfile.TemporaryDirectory() as d,mock.patch.object(m,'WORK',Path(d)):
   env=self.env_fixture(d);env['HOME']='/unapproved';
   with mock.patch.object(m,'run') as run:
    with self.assertRaisesRegex(RuntimeError,'HOME not isolated'):m.start_runtime_adb(Path(d)/'sdk/platform-tools/adb',env)
    run.assert_not_called()
 def test_server_starts_once_with_bounded_timeout_before_key_metadata_check(self):
  events=[]
  with tempfile.TemporaryDirectory() as d,mock.patch.object(m,'WORK',Path(d)):
   env=self.env_fixture(d);adb=Path(d)/'sdk/platform-tools/adb';output=io.StringIO()
   with mock.patch.object(m,'run',side_effect=lambda *a,**k:events.append('start')) as run,mock.patch.object(Path,'lstat',self.metadata(events)),contextlib.redirect_stdout(output):m.start_runtime_adb(adb,env)
   run.assert_called_once_with('adb-start-server',[adb,'start-server'],env,timeout=15)
  self.assertEqual(events,['start','metadata:adbkey','metadata:adbkey.pub'])
  report=json.loads(output.getvalue().split(' ',1)[1]);self.assertTrue(report['keyMetadataSafe']);self.assertEqual(report['initializationHypothesis'],'unproven')
 def test_failed_server_start_propagates_before_keys_or_emulator(self):
  with tempfile.TemporaryDirectory() as d,mock.patch.object(m,'WORK',Path(d)):
   env=self.env_fixture(d);events=[]
   with mock.patch.object(m,'run',side_effect=m.subprocess.TimeoutExpired('fixture',15)),mock.patch.object(Path,'lstat',self.metadata(events)),mock.patch.object(m.subprocess,'Popen') as popen,mock.patch.object(m,'stop_runtime_adb',return_value={}) as stop,contextlib.redirect_stdout(io.StringIO()):
    with self.assertRaises(m.subprocess.TimeoutExpired):m.start_runtime_adb(Path(d)/'sdk/platform-tools/adb',env)
   stop.assert_called_once_with(Path(d)/'sdk/platform-tools/adb',env)
   self.assertEqual(events,[]);popen.assert_not_called()
 def test_unsafe_private_key_permissions_fail_without_exporting_key_material(self):
  with tempfile.TemporaryDirectory() as d,mock.patch.object(m,'WORK',Path(d)):
   env=self.env_fixture(d);output=io.StringIO()
   with mock.patch.object(m,'run'),mock.patch.object(Path,'lstat',self.metadata([],mode=0o644)),mock.patch.object(m,'stop_runtime_adb',return_value={}) as stop,contextlib.redirect_stdout(output):
    with self.assertRaisesRegex(RuntimeError,'private key permissions'):m.start_runtime_adb(Path(d)/'sdk/platform-tools/adb',env)
   self.assertNotIn('SDK_PROBE_ADB_READY',output.getvalue());stop.assert_called_once()
 def test_missing_or_tiny_key_metadata_cannot_claim_ready(self):
  with tempfile.TemporaryDirectory() as d,mock.patch.object(m,'WORK',Path(d)):
   env=self.env_fixture(d);output=io.StringIO()
   with mock.patch.object(m,'run'),mock.patch.object(Path,'lstat',self.metadata([],size=10)),mock.patch.object(m,'stop_runtime_adb',return_value={}) as stop,contextlib.redirect_stdout(output):
    with self.assertRaisesRegex(RuntimeError,'not safely ready'):m.start_runtime_adb(Path(d)/'sdk/platform-tools/adb',env)
   self.assertNotIn('SDK_PROBE_ADB_READY',output.getvalue());stop.assert_called_once()
 def test_per_poll_evidence_redacts_stderr_serials_and_foreign_fields(self):
  secret='fictional-secret-token';output=io.StringIO()
  boot=SimpleNamespace(stdout='',stderr='device unauthorized '+secret,returncode=1)
  devices={'outcome':'ok','exitCode':0,'value':m.diagnostic_adb_value('devices',b'private-serial unauthorized\nemulator-5554 unauthorized\n'),'secret':secret}
  with contextlib.redirect_stdout(output):m.emit_boot_poll(1,3.25,boot,devices)
  report=json.loads(output.getvalue().split(' ',1)[1]);self.assertTrue(report['diagnosticOnly']);self.assertEqual(report['transportState'],'unauthorized')
  self.assertNotIn(secret,output.getvalue());self.assertNotIn('private-serial',output.getvalue());self.assertNotIn('emulator-5554',output.getvalue())
 def test_per_poll_export_is_hard_bounded_and_does_not_become_acceptance(self):
  output=io.StringIO();boot=SimpleNamespace(stdout='x'*1000000,stderr='x'*1000000,returncode=0)
  with contextlib.redirect_stdout(output):
   for attempt in [-1,0,1,128,129,2**100]:m.emit_boot_poll(attempt,float('inf'),boot,{'value':{'deviceCount':'x'*1000000}})
  lines=output.getvalue().splitlines();self.assertEqual(len(lines),2)
  for line in lines:
   self.assertLessEqual(len(line.encode()),1024+len('SDK_PROBE_BOOT_POLL '));report=json.loads(line.split(' ',1)[1]);self.assertTrue(report['diagnosticOnly']);self.assertEqual(report['bootProperty'],'unrecognized')
   self.assertNotIn('officialSDKConstructorAndReleasePassed',report)
 def test_per_poll_transport_classification_uses_only_closed_states(self):
  for text,expected in [('device offline','offline'),('no devices/emulators found','no_device'),('more than one device/emulator','multiple_devices'),('cannot connect to daemon','unavailable'),('fictional-private-detail','unknown')]:
   output=io.StringIO()
   with contextlib.redirect_stdout(output):m.emit_boot_poll(1,1,SimpleNamespace(stdout='',stderr=text,returncode=1),{})
   self.assertEqual(json.loads(output.getvalue().split(' ',1)[1])['transportState'],expected)
 def test_runtime_orders_one_start_before_launch_with_same_environment(self):
  tree=ast.parse((HERE/'probe.py').read_text());runtime=next(x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=='runtime')
  calls=[]
  class Visitor(ast.NodeVisitor):
   def visit_Call(self,node):calls.append(node);self.generic_visit(node)
  Visitor().visit(runtime)
  start=[x for x in calls if isinstance(x.func,ast.Name) and x.func.id=='start_runtime_adb'];self.assertEqual(len(start),1)
  launch=next(x for x in calls if isinstance(x.func,ast.Attribute) and isinstance(x.func.value,ast.Name) and x.func.value.id=='subprocess' and x.func.attr=='Popen')
  self.assertLess(start[0].lineno,launch.lineno);self.assertEqual(ast.dump(start[0].args[1]),"Name(id='env', ctx=Load())")
  self.assertEqual(ast.dump(next(k.value for k in launch.keywords if k.arg=='env')),"Name(id='env', ctx=Load())")

class DeprecatedHomeAndCleanup(unittest.TestCase):
 def env_fixture(self,d):
  home=Path(d)/'.android';home.mkdir()
  return {'HOME':str(Path(d)),'ANDROID_USER_HOME':str(home),'ANDROID_EMULATOR_HOME':str(home)}
 def socket_fixture(self,code):
  s=mock.MagicMock();s.__enter__.return_value=s;s.connect_ex.return_value=code;return s
 def test_deprecated_home_is_removed_without_changing_parent_environment(self):
  with tempfile.TemporaryDirectory() as d,mock.patch.object(m,'WORK',Path(d)),mock.patch.dict(m.os.environ,{'ANDROID_SDK_HOME':'/foreign'},clear=True):
   env=m.runtime_env();self.assertNotIn('ANDROID_SDK_HOME',env);self.assertEqual(m.os.environ['ANDROID_SDK_HOME'],'/foreign')
 def test_start_rejects_reintroduced_deprecated_home_before_execution(self):
  with tempfile.TemporaryDirectory() as d,mock.patch.object(m,'WORK',Path(d)):
   env=self.env_fixture(d);env['ANDROID_SDK_HOME']=d
   with mock.patch.object(m,'run') as run,mock.patch.object(m.socket,'socket') as sock:
    with self.assertRaisesRegex(RuntimeError,'deprecated SDK home present'):m.start_runtime_adb(Path(d)/'sdk/platform-tools/adb',env)
    run.assert_not_called();sock.assert_not_called()
 def test_cleanup_is_fixed_bounded_command_in_exact_same_environment(self):
  with tempfile.TemporaryDirectory() as d,mock.patch.object(m,'WORK',Path(d)):
   env=self.env_fixture(d);adb=Path(d)/'sdk/platform-tools/adb';sock=self.socket_fixture(m.errno.ECONNREFUSED)
   with mock.patch.object(m.subprocess,'run',return_value=SimpleNamespace(returncode=0)) as run,mock.patch.object(m.socket,'socket',return_value=sock):result=m.stop_runtime_adb(adb,env)
   run.assert_called_once_with([str(adb),'kill-server'],cwd=m.WORK,env=env,capture_output=True,timeout=5)
   sock.settimeout.assert_called_once_with(1);sock.connect_ex.assert_called_once_with(('127.0.0.1',5037));self.assertTrue(result['adbServerCleanupVerified'])
 def test_invalid_cleanup_environment_never_executes_or_connects(self):
  with tempfile.TemporaryDirectory() as d,mock.patch.object(m,'WORK',Path(d)):
   env=self.env_fixture(d);env['HOME']='/other'
   with mock.patch.object(m.subprocess,'run') as run,mock.patch.object(m.socket,'socket') as sock:result=m.stop_runtime_adb(Path(d)/'sdk/platform-tools/adb',env)
   self.assertFalse(result['adbServerCleanupAttempted']);self.assertFalse(result['adbServerCleanupVerified']);run.assert_not_called();sock.assert_not_called()
 def test_open_listener_cannot_be_reported_as_shutdown(self):
  with tempfile.TemporaryDirectory() as d,mock.patch.object(m,'WORK',Path(d)):
   env=self.env_fixture(d)
   with mock.patch.object(m.subprocess,'run',return_value=SimpleNamespace(returncode=0)),mock.patch.object(m.socket,'socket',return_value=self.socket_fixture(0)):
    result=m.stop_runtime_adb(Path(d)/'sdk/platform-tools/adb',env)
   self.assertFalse(result['adbServerCleanupVerified']);self.assertEqual(result['adbServerCleanupOutcome'],'listener_unconfirmed')
 def test_timed_out_kill_is_not_verified_even_if_no_listener_is_seen(self):
  with tempfile.TemporaryDirectory() as d,mock.patch.object(m,'WORK',Path(d)):
   env=self.env_fixture(d)
   with mock.patch.object(m.subprocess,'run',side_effect=m.subprocess.TimeoutExpired('fixture',5)),mock.patch.object(m.socket,'socket',return_value=self.socket_fixture(m.errno.ECONNREFUSED)):
    result=m.stop_runtime_adb(Path(d)/'sdk/platform-tools/adb',env)
   self.assertFalse(result['adbServerCleanupVerified']);self.assertEqual(result['adbServerCleanupOutcome'],'timeout')
 def cleanup(self,result):
  helper=Diagnostics();proc,calls=helper.cleanup_fixture();log=io.StringIO();output=io.StringIO()
  return proc,log,output,calls,result
 def test_confirmed_adb_cleanup_is_recorded_after_emulator_teardown(self):
  proc,log,output,calls,result=self.cleanup({'adbServerCleanupAttempted':True,'adbServerCleanupVerified':True,'adbServerListenerClosed':True,'adbServerCleanupExitCode':0,'adbServerCleanupOutcome':'ok'})
  with mock.patch.object(m,'stop_runtime_adb',return_value=result) as stop,contextlib.redirect_stdout(output):m.cleanup_emulator(proc,log,{},'fixture-adb',{'fixture':'env'})
  self.assertEqual(calls,[('terminate',),('wait',15)]);stop.assert_called_once_with('fixture-adb',{'fixture':'env'})
  self.assertTrue(json.loads(output.getvalue().split(' ',1)[1])['cleanup']['adbServerCleanupVerified'])
 def test_unconfirmed_adb_cleanup_fails_an_otherwise_successful_run(self):
  proc,log,output,calls,result=self.cleanup({'adbServerCleanupAttempted':True,'adbServerCleanupVerified':False,'adbServerCleanupOutcome':'timeout'})
  with mock.patch.object(m,'stop_runtime_adb',return_value=result),contextlib.redirect_stdout(output):
   with self.assertRaisesRegex(RuntimeError,'ADB cleanup not confirmed'):m.cleanup_emulator(proc,log,{},'fixture-adb',{})
  self.assertTrue(log.closed)
 def test_cleanup_does_not_mask_original_boot_failure(self):
  proc,log,output,calls,result=self.cleanup({'adbServerCleanupAttempted':True,'adbServerCleanupVerified':False,'adbServerCleanupOutcome':'timeout'})
  with mock.patch.object(m,'stop_runtime_adb',return_value=result),contextlib.redirect_stdout(output):
   with self.assertRaisesRegex(RuntimeError,'original boot failure'):
    try:raise RuntimeError('original boot failure')
    finally:m.cleanup_emulator(proc,log,{},'fixture-adb',{})
  self.assertTrue(log.closed)
if __name__=='__main__':unittest.main(verbosity=2)
