"""Connect a local browser to the offline Analyzer's fixed container loopback."""
import argparse
from errno import EADDRINUSE
import json
import os
from pathlib import Path
import re
from select import select
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
import subprocess
import sys
from threading import BoundedSemaphore, Thread


LOOPBACK = '127.0.0.1'
PYTHON = '/opt/cloudpath-env/bin/python'
BUFFER = 65536
IDLE_TIMEOUT = 75
MAX_CONNECTIONS = 8

# Docker exec supplies only byte streams. The destination host is always loopback.
CONTAINER_RELAY = """
import os
import socket
import sys
from threading import Thread

def feed(connection):
    with open(0, 'rb', buffering=0) as incoming:
        try:
            while data := incoming.read(65536):
                connection.sendall(data)
            connection.shutdown(socket.SHUT_WR)
        except OSError:
            pass

with socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=75) as connection:
    Thread(target=feed, args=(connection,), daemon=True).start()
    try:
        while data := connection.recv(65536):
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
    except OSError:
        pass
"""


def analyzer_container(project, compose):
    command = ['docker', 'compose', '-p', project, '-f', str(compose), 'ps', '-q', 'analyzer']
    container = subprocess.check_output(command, text=True, timeout=15).strip()
    if not re.fullmatch(r'[a-f0-9]{64}', container):
        raise ValueError('한 개의 실행 중인 Analyzer 컨테이너가 필요합니다.')
    inspected = subprocess.check_output(['docker', 'inspect', container], text=True, timeout=15)
    config, = json.loads(inspected)
    host = config['HostConfig']
    labels = config['Config']['Labels']
    if not (config['State']['Running'] and labels.get('com.docker.compose.project') == project
            and labels.get('com.docker.compose.service') == 'analyzer' and host['NetworkMode'] == 'none'
            and config['Config']['User'] == '10001:10001' and host['ReadonlyRootfs']
            and host['CapDrop'] == ['ALL'] and not host['Privileged'] and not host['Binds']
            and not host['PortBindings'] and not config['Mounts']
            and 'no-new-privileges:true' in host['SecurityOpt']):
        raise ValueError('Analyzer 컨테이너의 로컬 격리 설정이 일치하지 않습니다.')
    args = config.get('Args', [])
    if (config.get('Path') != PYTHON or len(args) != 3
            or args[:2] != ['scripts/serve_cloudpath.py', '--port']
            or not re.fullmatch(r'[0-9]{1,5}', args[2]) or not 1 <= int(args[2]) <= 65535):
        raise ValueError('Analyzer의 고정 포트 실행 인자를 확인할 수 없습니다. Compose의 CLOUDPATH_PORT를 1~65535로 설정하세요.')
    return container, int(args[2])


def feed(client, incoming):
    with incoming:
        try:
            while data := client.recv(BUFFER):
                incoming.write(data)
                incoming.flush()
        except OSError:
            pass


class LocalRelay(ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = sys.platform != 'win32'

    def __init__(self, container, port):
        self.command = ['docker', 'exec', '-i', container, PYTHON, '-B', '-c', CONTAINER_RELAY,
                        str(port)]
        self.slots = BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__((LOOPBACK, port), RelayConnection)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


class RelayConnection(BaseRequestHandler):
    def handle(self):
        self.request.settimeout(IDLE_TIMEOUT)
        try:
            with subprocess.Popen(self.server.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL) as process:
                worker = Thread(target=feed, args=(self.request, process.stdin), daemon=True)
                worker.start()
                try:
                    while select([process.stdout], [], [], IDLE_TIMEOUT)[0]:
                        data = os.read(process.stdout.fileno(), BUFFER)
                        if not data:
                            break
                        self.request.sendall(data)
                finally:
                    try:
                        self.request.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    if process.poll() is None:
                        process.kill()
                    worker.join(timeout=1)
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', type=Path, required=True)
    parser.add_argument('--project', default='cloudpath-rc62-qa')
    args = parser.parse_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]*', args.project):
        parser.error('Compose 프로젝트 이름이 올바르지 않습니다.')
    try:
        container, port = analyzer_container(args.project, args.compose.resolve(strict=True))
        try:
            relay = LocalRelay(container, port)
        except OSError as error:
            if error.errno != EADDRINUSE and getattr(error, 'winerror', None) != 10048:
                raise
            raise ValueError(f'로컬 포트 {port}이(가) 이미 사용 중입니다. '
                             '포트를 비우거나 CLOUDPATH_PORT를 변경한 뒤 Compose를 다시 실행하세요.') from error
        with relay as server:
            print(f'CloudPath Analyzer · http://{LOOPBACK}:{port}/', flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
