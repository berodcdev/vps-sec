#!/usr/bin/env python3
"""Boot Ubuntu in isolated QEMU (no host root), exercise actual SSH/UFW/systemd.

python3 tests/vm/run.py --release 24.04
--connect-port / --key allow resuming a disposable VM created for this test.
"""
import argparse
import hashlib
import http.server
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request


def run(args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scenario', choices=['full', 'docker'], default='full')
    parser.add_argument('--release', choices=['22.04', '24.04', '26.04'], default='24.04')
    parser.add_argument('--connect-port', type=int)
    parser.add_argument('--key', type=Path)
    parser.add_argument('--resume', action='store_true', help='retoma verify/upgrade após expiração já executada')
    parser.add_argument('--keep-on-failure', action='store_true', help='preserva VM para diagnóstico/reuso quando um teste falha')
    parser.add_argument('--cache', type=Path, default=Path('/tmp/vps-sec-vm-cache'))
    args = parser.parse_args()
    for cmd in ['ssh', 'ssh-keygen', 'tar', 'curl']:
        if not shutil.which(cmd):
            parser.error(f'dependência ausente: {cmd}')
    if args.resume and not args.connect_port:
        parser.error('--resume requer --connect-port e --key')
    if args.connect_port and not args.key:
        parser.error('--connect-port requer --key')
    repo = Path(__file__).resolve().parents[2]
    work = Path(tempfile.mkdtemp(prefix='vps-sec-vm-'))
    print(f'Evidências: {work}', flush=True)
    proc = server = data_disk = None
    console = None
    succeeded = False
    try:
        if args.connect_port:
            port, key = args.connect_port, args.key.resolve()
        else:
            if not shutil.which('qemu-system-x86_64'):
                parser.error('dependência ausente: qemu-system-x86_64')
            args.cache.mkdir(parents=True, exist_ok=True)
            base = f'https://cloud-images.ubuntu.com/releases/{args.release}/release/'
            name = f'ubuntu-{args.release}-server-cloudimg-amd64.img'
            image = args.cache / name
            sums = urllib.request.urlopen(base + 'SHA256SUMS', timeout=60).read().decode()
            expected = next(line.split()[0] for line in sums.splitlines()
                            if line.split()[-1].lstrip('*') == name)
            if not image.exists():
                temp_image = image.with_suffix('.download')
                run(['curl', '-fL', '--retry', '2', '--max-time', '900', base + name, '-o', str(temp_image)])
                temp_image.rename(image)
            with image.open('rb') as f:
                digest = hashlib.sha256()
                for chunk in iter(lambda: f.read(1024 * 1024), b''):
                    digest.update(chunk)
            if digest.hexdigest() != expected:
                raise RuntimeError(f'SHA256 da imagem não confere: {image}')
            (work / 'image-sha256.txt').write_text(f'{expected}  {name}\n')
            key = work / 'key'
            run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)])
            pub = key.with_suffix('.pub').read_text().strip()
            (work / 'user-data').write_text(
                '#cloud-config\nusers:\n  - name: ubuntu\n    sudo: ALL=(ALL) NOPASSWD:ALL\n'
                '    shell: /bin/bash\n    ssh_authorized_keys:\n      - ' + pub + '\n'
                'write_files:\n  - path: /etc/vps-sec-test-vm\n    content: disposable\n    permissions: "0600"\n')
            (work / 'meta-data').write_text('instance-id: vps-sec-test\nlocal-hostname: vps-sec-test\n')
            (work / 'vendor-data').write_text('')

            class Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    if self.path not in ['/user-data', '/meta-data', '/vendor-data']:
                        self.send_error(404)
                        return
                    data = (work / self.path[1:]).read_bytes()
                    self.send_response(200)
                    self.send_header('Content-Length', str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)

                def log_message(self, *_):
                    pass

            server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            port = free_port()
            app_port = free_port()
            data_disk = work / 'docker.raw'
            with data_disk.open('wb') as disk:
                disk.truncate(8 * 1024**3)
            accel = 'kvm' if os.access('/dev/kvm', os.R_OK | os.W_OK) else 'tcg'
            console = (work / 'console.log').open('wb')
            proc = subprocess.Popen([
                'qemu-system-x86_64', '-accel', accel, '-m', '2048', '-smp', '2',
                '-nographic', '-monitor', 'none', '-serial', 'stdio', '-boot', 'c',
                '-S', '-qmp', f'unix:{work / "qmp.sock"},server=on,wait=off',
                '-drive', f'file={image},format=qcow2,if=virtio,snapshot=on',
                '-drive', f'file={data_disk},format=raw,if=virtio',
                '-nic', f'user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:{port}-:22,'
                f'hostfwd=tcp:127.0.0.1:{app_port}-:18081',
                '-smbios', 'type=1,serial=ds=nocloud-net;s=http://10.0.2.2:'
                f'{server.server_port}/'], stdout=console, stderr=subprocess.STDOUT)
            # Expanda só o overlay snapshot; o cache oficial permanece intacto.
            # Antes de iniciar a CPU, cloud-init pode crescer a partição raiz.
            with socket.socket(socket.AF_UNIX) as qmp:
                qmp.settimeout(30)
                for _ in range(100):
                    try:
                        qmp.connect(str(work / 'qmp.sock'))
                        break
                    except (FileNotFoundError, ConnectionRefusedError):
                        if proc.poll() is not None:
                            raise RuntimeError('QEMU não iniciou; consulte console.log')
                        time.sleep(0.1)
                stream = qmp.makefile('rwb')
                json.loads(stream.readline())

                def command(name, arguments=None):
                    request = {'execute': name}
                    if arguments is not None:
                        request['arguments'] = arguments
                    stream.write(json.dumps(request).encode() + b'\n')
                    stream.flush()
                    while True:
                        response = json.loads(stream.readline())
                        if 'error' in response:
                            raise RuntimeError(f'QMP: {response}')
                        if 'return' in response:
                            return response['return']

                command('qmp_capabilities')
                blocks = command('query-block')
                command('block_resize', {'device': blocks[0]['device'], 'size': 12 * 1024**3})
                command('cont')
                stream.close()
        ssh = ['ssh', '-i', str(key), '-p', str(port), '-o', 'BatchMode=yes',
               '-o', 'StrictHostKeyChecking=accept-new', '-o', 'LogLevel=ERROR',
               '-o', f'UserKnownHostsFile={work / "known_hosts"}',
               '-o', 'ConnectTimeout=5', 'ubuntu@127.0.0.1']
        deadline = time.monotonic() + 1200
        print('Aguardando boot e SSH (TCG pode levar vários minutos)...', flush=True)
        while time.monotonic() < deadline:
            if proc and proc.poll() is not None:
                raise RuntimeError('QEMU encerrou; consulte console.log')
            if subprocess.run(ssh + ['true'], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode == 0:
                break
            time.sleep(5)
        else:
            raise TimeoutError('SSH não respondeu em 20 minutos')
        # Reuso é permitido apenas em QEMU com hostname exclusivo de homologação.
        run(ssh + ["test $(hostname) = vps-sec-test && "
                   "case $(systemd-detect-virt) in qemu|kvm) sudo touch /etc/vps-sec-test-vm;; *) exit 77;; esac"])
        tar = subprocess.Popen(['tar', '-czf', '-', '-C', str(repo), 'bin', 'lib', 'modules',
                                'systemd', 'etc', 'VERSION', 'install.sh', 'uninstall.sh',
                                'README.md', 'tests/vm/guest.sh'], stdout=subprocess.PIPE)
        try:
            run(ssh + ['mkdir -p /home/ubuntu/vps-sec-src && tar xzf - -C /home/ubuntu/vps-sec-src'], stdin=tar.stdout)
        finally:
            tar.stdout.close()
            if tar.wait() != 0:
                raise RuntimeError('Falha empacotando código')
        guest = 'sudo bash /home/ubuntu/vps-sec-src/tests/vm/guest.sh '
        if not args.resume and args.scenario == 'full':
            for stage in ['prepare', 'confirm', 'expire']:
                run(ssh + [guest + stage], timeout=900)
            # Os timers originais precisam expirar sem confirmação.
            for remaining in range(330, 0, -30):
                print(f'Aguardando timers reais: até {remaining}s', flush=True)
                time.sleep(30)
        if args.scenario == 'docker' and not args.resume:
            run(ssh + [guest + 'bootstrap'], timeout=900)
        if args.scenario == 'full':
            # Esta chamada abre uma NOVA conexão após o rollback.
            run(ssh + [guest + 'verify'], timeout=240)
            run(ssh + [guest + 'upgrade'], timeout=900)
            run(ssh + [guest + 'safe'], timeout=900)
        run(ssh + [guest + 'compose'], timeout=1800)
        run(ssh + [guest + 'detect'], timeout=900)
        if not args.connect_port:
            run(['curl', '-fsS', '--retry', '10', '--retry-delay', '2',
                 '--retry-all-errors', '--max-time', '10', f'http://127.0.0.1:{app_port}/'])
        run(ssh + [guest + 'swarm'], timeout=900)
        if not args.connect_port:
            run(['curl', '-fsS', '--retry', '10', '--retry-delay', '2',
                 '--retry-all-errors', '--max-time', '10', f'http://127.0.0.1:{app_port}/'])
        succeeded = True
        print(f'HOMOLOGAÇÃO {args.release} ({args.scenario}): PASSOU', flush=True)
    finally:
        if proc and (succeeded or not args.keep_on_failure):
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        if proc and proc.poll() is None:
            print(f'VM preservada: --connect-port {port} --key {key}; PID QEMU {proc.pid}', flush=True)
        elif data_disk:
            data_disk.unlink(missing_ok=True)
        if server:
            server.shutdown()
        if console:
            console.close()


if __name__ == '__main__':
    main()
