#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Print QMP state from the VM directory. Optionally save a screendump."""
import argparse
import json
from pathlib import Path
import socket


def uart_summary(path):
    # Only report the last visible boot. Firmware and Linux may share a log.
    stage = 'no boot marker'
    panic = None
    with path.open('rb') as log:
        for number, line in enumerate(log, 1):
            if b'UEFI firmware (version ' in line:
                stage, panic = 'UEFI firmware', None
            elif b'GNU GRUB' in line:
                stage, panic = 'GRUB (no later Linux serial marker)', None
            elif b'Linux version ' in line:
                stage, panic = 'Linux kernel', None
            elif b'Kernel panic - not syncing:' in line and panic is None:
                panic = f'PANIC line {number}: {ascii(line.strip()[:300].decode(errors="replace"))}'
            elif b'Run /' in line and b'as init process' in line:
                stage = 'kernel starting init'
    return panic or stage


def gpu_summary(command):
    # These experimental QMP commands are not available on every QEMU build.
    try:
        for dev in command('x-query-virtio'):
            if dev['name'] != 'virtio-gpu':
                continue
            path = dev['path']
            state = command('x-query-virtio-status', path=path)
            if not state['started']:
                return 'virtio-gpu: driver not ready'
            queue = command('x-query-virtio-queue-status', path=path, queue=0)
            return f"virtio-gpu: driver ready, control queue used-idx={queue['used-idx']} (not a frame count)"
        return 'virtio-gpu: not listed'
    except (KeyError, ValueError):
        return 'virtio-gpu: diagnostic unavailable'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', nargs='?', choices=['screen', 'uart', 'profile'])
    parser.add_argument('--seconds', type=float, default=10, help='profile interval (0, 300] seconds')
    parser.add_argument('--save', type=Path, help='save profile snapshots to a new JSON file')
    parser.add_argument('--log', type=Path, help='UART file (default: newest timestamp in filename)')
    args = parser.parse_args()
    path = args.log or max(Path.cwd().glob('[0-9]' * 8 + '-' + '[0-9]' * 6 + '.uart'), default=None)
    if path is None:
        if args.action == 'uart':
            parser.error('No timestamped UART log found; specify --log PATH')
    else:
        try:
            print('UART', path, uart_summary(path))
        except OSError as error:
            if args.action == 'uart':
                parser.error(str(error))
            print('UART unavailable:', error)
    if args.action == 'uart':
        return
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(12)
        sock.connect('qmp.sock')
        with sock.makefile('rb') as stream:
            if 'QMP' not in json.loads(stream.readline()):
                raise ValueError('Missing QMP greeting')

            def command(name, **args):
                msg = {'execute': name, 'arguments': args}
                sock.sendall(json.dumps(msg).encode() + b'\r\n')
                while True:
                    reply = json.loads(stream.readline())
                    if 'event' in reply:
                        continue
                    if 'return' not in reply:
                        raise ValueError(reply)
                    return reply['return']

            command('qmp_capabilities')
            if args.action == 'profile':
                from el1_profile import profile
                profile(command, args.seconds, args.save)
                return
            print(command('query-status'), command('query-kvm'))
            print('vCPUs', len(command('query-cpus-fast')), command('query-memory-size-summary'))
            print(command('query-vnc'))
            print(gpu_summary(command))
            for block in command('query-blockstats'):
                if block.get('device') in ('cd', 'system'):
                    print(block['device'], 'read bytes', block['stats']['rd_bytes'])
            for block in command('query-block'):
                media = block.get('inserted')
                if media:
                    print(block['device'], media['file'], media['drv'],
                          'ro' if media['ro'] else 'rw', media['image']['virtual-size'])
            print(command('human-monitor-command', **{'command-line': 'info network'}).strip())
            if args.action == 'screen':
                command('screendump', filename=str(Path('display.ppm').resolve()))


if __name__ == '__main__':
    main()
