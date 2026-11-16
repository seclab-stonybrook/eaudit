"""Visible CPU resources for calibration planning; never changes scheduling."""
import json
import math
import os
from pathlib import Path

POLICY_VERSION = 'unrestricted-multilevel-v1'


def cpu_resources(affinity=None, sys_cpu=Path('/sys/devices/system/cpu'),
                  cgroup_root=Path('/sys/fs/cgroup'),
                  proc_cgroup=Path('/proc/self/cgroup')):
    if affinity is None:
        affinity = (os.sched_getaffinity(0) if hasattr(os, 'sched_getaffinity')
                    else range(os.cpu_count() or 1))
    cpus = sorted(affinity)
    if not cpus:
        raise ValueError('no available CPUs')
    cores = set()
    topology = []
    for cpu in cpus:
        directory = sys_cpu / f'cpu{cpu}' / 'topology'
        try:
            key = (int((directory / 'physical_package_id').read_text()),
                   int((directory / 'core_id').read_text()))
        except (OSError, ValueError):
            key = ('unknown', cpu)
        cores.add(key)
        topology.append([cpu, *key])
    # Include the process cgroup and all visible ancestors, not just the
    # namespace root. Ancestors outside a container's namespace are invisible.
    leaf = cgroup_root
    try:
        for line in proc_cgroup.read_text().splitlines():
            if line.startswith('0::'):
                relative = Path(line[3:].lstrip('/'))
                if '..' not in relative.parts:
                    candidate = cgroup_root / relative
                    if candidate.is_dir():
                        leaf = candidate
                break
    except OSError:
        pass
    quotas, capacity = {}, float(len(cpus))
    node = leaf
    while True:
        try:
            raw = (node / 'cpu.max').read_text().strip()
            quota, period = raw.split()
            if int(period) <= 0 or (quota != 'max' and int(quota) <= 0):
                raise ValueError('nonpositive cpu.max')
            quotas[str(node.relative_to(cgroup_root))] = raw
            if quota != 'max':
                capacity = min(capacity, int(quota) / int(period))
        except (OSError, ValueError):
            pass
        if node == cgroup_root:
            break
        node = node.parent
    full = max(1, math.ceil(capacity))
    return dict(policy=POLICY_VERSION, affinity=cpus, topology=topology,
                physical_cores=len(cores), logical_cpus=len(cpus),
                cpu_capacity=capacity, full_concurrency=full,
                physical_concurrency=min(len(cores), full), cpu_max=quotas)


def probe_concurrencies(resources):
    """Logarithmic ramp including physical and full effective concurrency."""
    full = resources['full_concurrency']
    levels = {1, resources['physical_concurrency'], full}
    value = 2
    while value < full:
        levels.add(value)
        value *= 2
    return sorted(levels)


if __name__ == '__main__':
    print(json.dumps(cpu_resources(), sort_keys=True))
