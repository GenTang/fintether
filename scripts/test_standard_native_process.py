import threading,json,os,pathlib,socket,subprocess,sys,tempfile,unittest
from standard_native_process import recovery_directory,failure_record,proof_exchange

class NativeFailureTests(unittest.TestCase):
    def test_natural_exit_retains_status_stderr_without_secrets(self):
        p=subprocess.Popen([sys.executable,'-c',"import sys;print('fixture-secret-credential-value',file=sys.stderr);print('socket path too long',file=sys.stderr);sys.exit(7)"],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            p.wait(timeout=5);r=failure_record(p,secrets=['fixture-secret-credential-value']);self.assertEqual(r['returncode'],7);self.assertFalse(r['forced_cleanup']);self.assertIn('socket path too long',r['stderr']);self.assertNotIn('fixture-secret-credential-value',json.dumps(r))
        finally:
            if p.poll() is None:p.kill()
            p.communicate(timeout=5)
    def test_live_child_both_pipes_drained_and_exact_owned_pid_reaped(self):
        p=subprocess.Popen([sys.executable,'-c',"import os,time;os.write(2,b'known startup error\\n');os.write(1,b'x'*131072);time.sleep(30)"],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            r=failure_record(p,stdout=b'previous stdout');self.assertTrue(r['forced_cleanup']);self.assertIsNotNone(r['returncode']);self.assertIsNotNone(p.poll());self.assertIn('previous stdout',r['stdout'])
        finally:
            if p.poll() is None:p.kill()
            p.communicate(timeout=5)
    def test_proof_exchange_uses_required_eof_before_response(self):
        with tempfile.TemporaryDirectory(prefix='aa9-ipc-') as d:
            endpoint=pathlib.Path(d)/'proof.sock';server=socket.socket(socket.AF_UNIX);server.bind(str(endpoint));server.listen();errors=[]
            def serve():
                try:
                    with server.accept()[0] as peer:
                        peer.settimeout(.15);raw=b''
                        try:
                            while True:
                                b=peer.recv(8192)
                                if not b:break
                                raw+=b
                            value={'device_key_proof':'scoped-proof','device_public_key_hex':'fixture-public'} if json.loads(raw)=={'purpose':'bootstrap'} else {'error':'proof_refused'}
                        except TimeoutError:value={'error':'proof_refused'}
                        peer.sendall(json.dumps(value).encode())
                except BaseException as e:errors.append(type(e).__name__)
            thread=threading.Thread(target=serve);thread.start()
            try:self.assertEqual(proof_exchange(endpoint,{'purpose':'bootstrap'}),{'device_key_proof':'scoped-proof','device_public_key_hex':'fixture-public'})
            finally:thread.join(timeout=3);server.close()
            self.assertFalse(thread.is_alive());self.assertFalse(errors)
    @unittest.skipUnless(sys.platform=='darwin','Darwin private socket boundary')
    def test_recovery_directory_retains_private_same_uid_and_fits_native_socket(self):
        with tempfile.TemporaryDirectory(prefix='aa9-pair-pty-') as d:
            root=pathlib.Path(d);p=recovery_directory(root);p.mkdir(mode=0o700);self.assertEqual(p.stat().st_uid,os.geteuid());self.assertEqual(p.stat().st_mode&0o777,0o700)
            with socket.socket(socket.AF_UNIX) as sock:sock.bind(str(p/'proof.sock'))
if __name__=='__main__':unittest.main()
