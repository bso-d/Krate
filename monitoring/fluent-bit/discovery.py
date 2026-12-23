#!/usr/bin/env python3
"""Expose only selected Docker log files to tail, without reading their payload."""
import json
import os
import sys
import time

DEFAULT_SOURCES = '/sources'
DEFAULT_GENERATION_FILE = '/run/krate/discovery-generation'


def check_health(sources, generation_file):
    """Return 0 when the current process published a fresh readiness receipt."""
    try:
        with open(generation_file, encoding='utf-8') as stream:
            generation = stream.read()
        with open(os.path.join(str(sources), '.ready'), encoding='utf-8') as stream:
            ready = json.load(stream)
        if not isinstance(ready, dict):
            return 1
        updated = ready['updated']
        if isinstance(updated, bool) or not isinstance(updated, (int, float)):
            return 1
        age = time.time() - updated
        return 0 if generation and ready.get('generation') == generation and 0 <= age <= 20 else 1
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError):
        return 1


def _try_fast_health(argv):
    """Handle --health before importing argparse, pathlib, signal, and uuid.

    Under a tight container CPU quota with PYTHONDONTWRITEBYTECODE=1, skipping
    those stdlib imports keeps the Docker healthcheck well under its timeout.
    Any unrecognized or ambiguous option falls through to argparse in main().
    """
    if '--health' not in argv:
        return None
    sources = DEFAULT_SOURCES
    generation_file = DEFAULT_GENERATION_FILE
    value_flags = ('--docker-root', '--sources', '--generation-file')
    idx = 0
    count = len(argv)
    while idx < count:
        arg = argv[idx]
        if arg == '--health':
            idx += 1
            continue
        if arg in value_flags:
            if idx + 1 >= count or argv[idx + 1].startswith('-'):
                return None
            val = argv[idx + 1]
            if arg == '--sources':
                sources = val
            elif arg == '--generation-file':
                generation_file = val
            idx += 2
            continue
        matched = False
        for flag in value_flags:
            prefix = flag + '='
            if arg.startswith(prefix):
                val = arg[len(prefix):]
                if flag == '--sources':
                    sources = val
                elif flag == '--generation-file':
                    generation_file = val
                matched = True
                break
        if not matched:
            return None
        idx += 1
    return check_health(sources, generation_file)


if __name__ == '__main__':
    _fast_rc = _try_fast_health(sys.argv[1:])
    if _fast_rc is not None:
        raise SystemExit(_fast_rc)

import argparse
from pathlib import Path
import re
import signal
import uuid

CONTAINER_ID = re.compile(r'[a-f0-9]{64}')
MAX_METADATA = 1024 * 1024


def refresh(docker_root, sources, excluded, generation=None, clean_receipt=True):
    """Admit selected log paths and return (selected, errors).

    A container whose metadata cannot be read keeps its existing source: removing
    a tailed link makes Fluent Bit drop the file offset, so re-admission would
    replay the whole log. Only positively unselected or removed containers are
    pruned. The receipt is written only when clean_receipt allows it.
    """
    docker_root = docker_root.resolve()
    selected = set()
    retained = set()
    errors = 0
    sources.mkdir(parents=True, exist_ok=True)
    # Failure to list the root aborts this cycle without pruning known sources.
    with os.scandir(docker_root) as entries:
        for entry in entries:
            if not CONTAINER_ID.fullmatch(entry.name) or not entry.is_dir(follow_symlinks=False):
                continue
            container = Path(entry.path)
            try:
                with (container / 'config.v2.json').open('rb') as stream:
                    raw = stream.read(MAX_METADATA + 1)
                if len(raw) > MAX_METADATA:
                    raise ValueError('metadata exceeds 1 MiB')
                data = json.loads(raw)
            except FileNotFoundError:
                # Docker writes metadata after creating the directory.
                retained.add(entry.name)
                continue
            except (OSError, ValueError, RecursionError) as exc:
                errors += 1
                retained.add(entry.name)
                print('Krate discovery: metadata unavailable for ' + entry.name + ': ' + str(exc), file=sys.stderr)
                continue
            name = data.get('Name') if isinstance(data, dict) else None
            if not isinstance(name, str):
                continue
            name = name.removeprefix('/')
            if name in excluded or not name.startswith(('krate-', 'epc-')):
                continue
            log = container / (entry.name + '-json.log')
            try:
                if not log.is_file():
                    continue
                directory = sources / entry.name
                directory.mkdir(exist_ok=True)
                link = directory / log.name
                if not link.is_symlink() or os.readlink(link) != str(log):
                    temporary = directory / ('.' + log.name)
                    temporary.unlink(missing_ok=True)
                    temporary.symlink_to(log)
                    os.replace(temporary, link)
                selected.add(entry.name)
            except OSError as exc:
                errors += 1
                retained.add(entry.name)
                print('Krate discovery: source unavailable for ' + entry.name + ': ' + str(exc), file=sys.stderr)
    with os.scandir(sources) as entries:
        for entry in entries:
            if (not CONTAINER_ID.fullmatch(entry.name) or not entry.is_dir(follow_symlinks=False)
                    or entry.name in selected or entry.name in retained):
                continue
            directory = Path(entry.path)
            try:
                (directory / (entry.name + '-json.log')).unlink(missing_ok=True)
                (directory / ('.' + entry.name + '-json.log')).unlink(missing_ok=True)
                directory.rmdir()
            except OSError as exc:
                errors += 1
                print('Krate discovery: could not prune ' + entry.name + ': ' + str(exc), file=sys.stderr)
    if clean_receipt:
        ready = sources / '.ready.tmp'
        ready.write_text(json.dumps({'updated': time.time(), 'sources': len(selected),
                                     'errors': errors, 'generation': generation}))
        os.replace(ready, sources / '.ready')
    return selected, errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--docker-root', type=Path, default=Path('/var/lib/docker/containers'))
    parser.add_argument('--sources', type=Path, default=Path(DEFAULT_SOURCES))
    parser.add_argument('--generation-file', type=Path, default=Path(DEFAULT_GENERATION_FILE))
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--health', action='store_true')
    parser.add_argument('--interval', type=float, default=5.0)
    # Consecutive erroring cycles before the helper exits, so the restart policy
    # makes a persistent problem visible instead of collecting silently less.
    parser.add_argument('--max-error-cycles', type=int, default=12)
    args = parser.parse_args()
    if args.health:
        return check_health(args.sources, args.generation_file)
    excluded = set(os.getenv('KRATE_EXCLUDED_CONTAINERS', '').split(','))
    running = True

    def stop(_signum, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    # The generation marker is on tmpfs, so previous-container readiness cannot
    # pass health even before this process initializes. Only an error-free
    # cycle publishes readiness.
    args.sources.mkdir(parents=True, exist_ok=True)
    (args.sources / '.ready').unlink(missing_ok=True)
    (args.sources / '.ready.tmp').unlink(missing_ok=True)
    generation = uuid.uuid4().hex
    args.generation_file.parent.mkdir(parents=True, exist_ok=True)
    args.generation_file.write_text(generation)
    error_cycles = 0
    while running:
        try:
            _, errors = refresh(args.docker_root, args.sources, excluded, generation,
                                clean_receipt=False)
        except OSError as exc:
            errors = 1
            print('Krate discovery: refresh failed: ' + str(exc), file=sys.stderr)
        error_cycles = error_cycles + 1 if errors else 0
        if errors:
            # Any erroring cycle is unhealthy at once; only a clean cycle republishes.
            (args.sources / '.ready').unlink(missing_ok=True)
        else:
            ready = args.sources / '.ready.tmp'
            ready.write_text(json.dumps({'updated': time.time(), 'generation': generation}))
            os.replace(ready, args.sources / '.ready')
        if args.once:
            return 0 if not errors else 1
        if error_cycles >= args.max_error_cycles:
            print('Krate discovery: errors persisted for ' + str(error_cycles) + ' cycles; exiting', file=sys.stderr)
            return 1
        deadline = time.monotonic() + args.interval
        while running and time.monotonic() < deadline:
            time.sleep(min(0.5, args.interval))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
