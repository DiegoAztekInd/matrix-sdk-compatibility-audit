from pathlib import Path
import importlib.util, tempfile, unittest, zipfile, io, tarfile, hashlib, json, ast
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
if __name__=='__main__':unittest.main(verbosity=2)
