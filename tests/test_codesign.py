"""Offline checks for private-CA code signing inputs and the signing script's guard rails.

Real signing and verification run in tests/codesign_windows_lab.py on the Windows CI runners.
"""
import argparse,importlib.util,re,tempfile,unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('builddist_offline',ROOT/'packaging/build-distributions.py')
build=importlib.util.module_from_spec(spec);spec.loader.exec_module(build)
SCRIPT=(ROOT/'packaging/CodeSigning.ps1').read_text(encoding='ascii')

def namespace(**values):
    data={k:None for k in build.SIGN_KEYS};data['timestamp_url']=None;data.update(values);return argparse.Namespace(**data)

class SigningOptionsTests(unittest.TestCase):
    def test_no_inputs_means_unsigned_build(self):
        self.assertIsNone(build.signing_options(namespace()))
    def test_partial_inputs_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            pfx=Path(tmp,'s.pfx');pfx.write_bytes(b'x')
            with self.assertRaisesRegex(ValueError,'Code signing needs'):build.signing_options(namespace(codesign_pfx=str(pfx)))
    def test_timestamp_alone_is_refused(self):
        with self.assertRaisesRegex(ValueError,'Timestamp URL'):build.signing_options(namespace(timestamp_url='http://ts.example'))
    def test_complete_inputs_resolve_existing_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            values={k:str(Path(tmp,k)) for k in build.SIGN_KEYS}
            for v in values.values():Path(v).write_bytes(b'x')
            opts=build.signing_options(namespace(**values))
            self.assertEqual(set(opts),set(build.SIGN_KEYS)|{'timestamp_url'})
            Path(values['codesign_root_cer']).unlink()
            with self.assertRaises(FileNotFoundError):build.signing_options(namespace(**values))

class PowerShellEnvironmentTests(unittest.TestCase):
    def test_powershell7_module_path_is_dropped_in_any_case(self):
        from unittest import mock
        for key in ('PSModulePath','PSMODULEPATH'):
            with mock.patch.dict(build.os.environ,{key:r'C:\pwsh7\Modules'},clear=False):
                env=build.ps_env()
                self.assertFalse([k for k in env if k.upper()=='PSMODULEPATH'])
                self.assertEqual(env.get('PATH'),build.os.environ.get('PATH'))

class ScriptGuardTests(unittest.TestCase):
    def test_never_relaxes_windows_protections(self):
        for forbidden in ('Set-ExecutionPolicy','Set-MpPreference','Add-MpPreference','SmartScreen','Unblock-File','Zone.Identifier'):
            self.assertNotIn(forbidden.lower(),SCRIPT.lower())
    def test_trust_only_in_machine_root_and_publisher_stores(self):
        stores=set(re.findall(r"Cert:\\(\w+)\\(\w+)",SCRIPT))
        self.assertEqual(stores,{('CurrentUser','My'),('LocalMachine','Root'),('LocalMachine','TrustedPublisher')})
    def test_signing_uses_sha256_and_pinned_root(self):
        self.assertIn("HashAlgorithm='SHA256'",SCRIPT)
        self.assertIn("1.3.6.1.5.5.7.3.3",SCRIPT)
        self.assertIn('SignerNotFromPinnedRoot',SCRIPT)
        self.assertIn('HashMismatch',SCRIPT)
    def test_root_is_limited_to_code_signing(self):
        # A root installed in Trusted Root must not be able to vouch for TLS sites.
        root=SCRIPT[SCRIPT.index('Code Signing Root'):SCRIPT.index('$leaf=New-SelfSignedCertificate')]
        self.assertIn('2.5.29.37={text}$CodeSigningEku',root)
    def test_private_keys_are_removed_from_the_store(self):
        self.assertIn('-DeleteKey',SCRIPT)
        self.assertIn('Distribute only the public root certificate',SCRIPT)
    def test_script_is_ascii_crlf(self):
        raw=(ROOT/'packaging/CodeSigning.ps1').read_bytes()
        self.assertNotIn(b'\n',raw.replace(b'\r\n',b''))

if __name__=='__main__':unittest.main()
