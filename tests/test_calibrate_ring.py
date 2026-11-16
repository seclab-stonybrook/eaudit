#!/usr/bin/env python3
import runpy
import subprocess
import tempfile
from pathlib import Path
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import json


REPO = Path(__file__).resolve().parent.parent
CALIBRATOR = REPO / 'eval/calibrate_ring'


def write_log(path, per_process_bytes, drain, used=20_000_000):
    lines = []
    capacity = 64 * 1024 * 1024
    for sample in range(1, 16):
        now = sample * 100_000_000
        lines.append(
            f'RING t={sample * 100}ms used={used}/{capacity} '
            f'produce=0 drain=0 fill=0 B/s serialized-drain={drain} '
            'B_MAX=0 T_P=0 B_MAX*=0 T_G=0 C=0 A_MAX=0 epoch=1\n')
        for pid in (10, 11):
            lines.append(
                f'BYTE_PROCESS t={now} dt=100000000 epoch=1 pid={pid} '
                f'start={pid} cg=1 bytes={per_process_bytes} rate=0 '
                'cpu_ns=100000000\n')
    lines.append(f'Throttle ring peak: {used}/{capacity} bytes\n')
    path.write_text(''.join(lines), encoding='ascii')


def write_ring(path, samples, capacity=64 * 1024 * 1024):
    """samples: (occupancy fraction, produce, drain, serialized-drain), 100 ms apart."""
    path.write_text(''.join(
        f'RING t={1000 + 100 * i}ms used={int(occupancy * capacity)}/{capacity} '
        f'({occupancy * 100:.1f}%) produce={produce} drain={drain} fill={produce - drain} B/s '
        f'serialized-drain={serialized} B_MAX=0 T_P=0 B_MAX*=0 T_G=0 C=0 A_MAX=0 epoch=1\n'
        for i, (occupancy, produce, drain, serialized) in enumerate(samples)), encoding='ascii')


class CalibrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.module = runpy.run_path(str(CALIBRATOR))

    def test_effective_cpu_count_is_positive(self):
        self.assertGreaterEqual(self.module['effective_cpu_count'](), 1)

    def test_resource_topology_and_nested_quota(self):
        from calibration_resources import cpu_resources, probe_concurrencies
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sys_cpu, cgroup = root / 'cpu', root / 'cgroup'
            for cpu in range(8):
                topology = sys_cpu / f'cpu{cpu}' / 'topology'
                topology.mkdir(parents=True)
                (topology / 'physical_package_id').write_text('0')
                (topology / 'core_id').write_text(str(cpu % 4))
            (cgroup / 'parent/leaf').mkdir(parents=True)
            proc = root / 'proc-cgroup'
            proc.write_text('0::/parent/leaf\n')
            (cgroup / 'cpu.max').write_text('max 100000')
            resources = cpu_resources(range(8), sys_cpu, cgroup, proc)
            self.assertEqual(resources['physical_cores'], 4)
            self.assertEqual(probe_concurrencies(resources), [1, 2, 4, 8])
            (cgroup / 'parent/cpu.max').write_text('150000 100000')
            (cgroup / 'parent/leaf/cpu.max').write_text('250000 100000')
            resources = cpu_resources(range(8), sys_cpu, cgroup, proc)
            self.assertEqual(resources['cpu_capacity'], 1.5)
            self.assertEqual(resources['full_concurrency'], 2)
            self.assertEqual(probe_concurrencies(resources), [1, 2])
            resources = cpu_resources([1, 5], sys_cpu, cgroup, proc)
            self.assertEqual(resources['physical_cores'], 1)

    def test_large_machine_ramp_includes_physical_and_logical_capacity(self):
        from calibration_resources import probe_concurrencies
        self.assertEqual(probe_concurrencies(dict(full_concurrency=64, physical_concurrency=32)),
                         [1, 2, 4, 8, 16, 32, 64])
        self.assertEqual(probe_concurrencies(dict(full_concurrency=32, physical_concurrency=32)),
                         [1, 2, 4, 8, 16, 32])
        self.assertEqual(probe_concurrencies(dict(full_concurrency=12, physical_concurrency=6)),
                         [1, 2, 4, 6, 8, 12])

    def test_benign_aggregate_is_floored_at_one_busy_cpu(self):
        envelope = self.module['benign_envelope']
        # 1 core + SMT: the benign suite never fills one CPU.
        bmax, bmax_star, measured = envelope([(1_830_000, 1_140_000), (900_000, 600_000)])
        self.assertEqual((bmax, measured), (1_830_000, 1_140_000))
        self.assertAlmostEqual(bmax_star, 1.01 * 1_830_000)
        # Larger hosts: the measured aggregate already exceeds B_MAX.
        self.assertEqual(envelope([(2_000_000, 9_000_000)]), (2_000_000, 9_000_000, 9_000_000))

    def test_production_source_names_a_background_process(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'benign.daemon'
            lines = []
            for sample in range(1, 16):
                now = sample * 100_000_000
                # Two workload processes (cgroup 1) and an idle daemon (cgroup
                # 2) that logs few bytes but twice as many per CPU-second.
                for pid, cgroup, size, cpu in ((10, 1, 100_000, 100_000_000),
                                               (11, 1, 100_000, 100_000_000),
                                               (99, 2, 2_000, 1_000_000)):
                    lines.append(f'BYTE_PROCESS t={now} dt=100000000 epoch=1 pid={pid} '
                                 f'start={pid} cg={cgroup} bytes={size} rate=0 cpu_ns={cpu}\n')
            path.write_text(''.join(lines), encoding='ascii')
            production = self.module['sustained_production'](path)
            self.assertEqual(production['workload_cgroup'], 1)
            self.assertEqual((production['source']['pid'], production['source']['cgroup']), (99, 2))
            self.assertAlmostEqual(production['source']['cpu_share'], .01)
            self.assertAlmostEqual(production['cpu_maximum'], 2_000_000)
            self.assertAlmostEqual(production['wall_maximum'], 2_020_000)
            self.assertEqual(self.module['calibrated_production'](path)[:2], (2_000_000, 2_020_000))

    def test_weak_full_load_is_not_hidden_by_more_fast_low_load_samples(self):
        capacity = self.module['conservative_capacity']
        self.assertEqual(capacity({'2': [30_000_000] * 12, '8': [6_000_000] * 3}), 6_000_000)

    def test_delivered_drain_ignores_a_stall_and_the_censored_full_ring(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'attack.daemon'
            # The consumer keeps up at 35 MB/s apart from one stall that briefly
            # backs up the ring; the full-ring tail is censored, idle edges ignored.
            write_ring(path, [(0, 0, 0, 0)] * 3 + [(.001, 45_000_000, 45_000_000, 35_000_000)] * 20 +
                       [(.14, 49_000_000, 14_000_000, 10_000_000)] +
                       [(.001, 45_000_000, 45_000_000, 35_000_000)] * 20 +
                       [(1., 13_000_000, 13_000_000, 10_000_000)] * 5 + [(0, 0, 0, 0)] * 3)
            self.assertEqual(self.module['delivered_drain'](path), (35_000_000, 41))
            write_ring(path, [(1., 13_000_000, 13_000_000, 10_000_000)] * 30)
            with self.assertRaisesRegex(RuntimeError, 'at or below 90% occupancy'):
                self.module['delivered_drain'](path)

    def test_defended_drain_uses_only_a_shrinking_backlog_of_a_held_attack(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'enforced.daemon'
            filling = [(.20, 60_000_000, 13_000_000, 10_000_000)] * 12
            held = [(.25, 9_000_000, 55_000_000, 40_000_000)] * 12
            after_workload = [(.15, 100_000, 60_000_000, 47_000_000)] * 12
            write_ring(path, filling + held + after_workload)
            self.assertEqual(self.module['defended_drain'](path), (40_000_000, 12))
            write_ring(path, filling + after_workload)
            self.assertEqual(self.module['defended_drain'](path), (None, 0))

    def closed_loop(self, outcomes):
        """Run closed_loop_capacity with enforced cases replaced by `outcomes`."""
        closed = self.module['closed_loop_capacity']
        calls = []

        def fake_check(args, evidence, label, values, tasks, loops):
            held, safe = outcomes[len(calls)]
            calls.append(dict(label=label, tasks=tasks,
                              C=values['consumer_drain_bytes_per_wall_sec']))
            return dict(defended_drain=held, safe=safe)

        with tempfile.TemporaryDirectory() as directory:
            args = SimpleNamespace(ring_mib=64, enforce_seconds=20., max_loops=50_000_000,
                                   validation_attempts=3, ring_buffer_seconds=1.)
            evidence = self.module['Evidence'](Path(directory), args)
            evidence.data['resources'].update(full_concurrency=8)
            evidence.data['cases'].append(dict(kind='attack', tasks=8, loops=1_000_000, seconds=10.))
            with patch.dict(closed.__globals__, enforced_check=fake_check):
                try:
                    result = closed(args, evidence, 2_600_000, 7_100_000, 49_000_000,
                                    {1: [], 8: []}, {'1': [12_000_000], '8': [30_000_000]})
                except RuntimeError as error:
                    result = error
        return result, calls

    def test_closed_loop_uses_the_held_drain_and_validates_oversubscribed(self):
        result, calls = self.closed_loop([(40_000_000, True), (39_000_000, True)])
        cwall, source, values = result
        self.assertEqual(cwall, 36_000_000)
        self.assertEqual(source, 'enforced drain')
        self.assertEqual([call['tasks'] for call in calls], [8, 32])
        self.assertEqual(calls[0]['C'], 27_000_000)  # provisional: best open-loop level
        self.assertEqual(values['consumer_drain_bytes_per_wall_sec'], 36_000_000)

    def test_closed_loop_lowers_capacity_until_the_ring_is_held(self):
        result, calls = self.closed_loop([(40_000_000, True), (None, False), (None, True)])
        self.assertEqual(result[0], 25_200_000)
        self.assertEqual([call['C'] for call in calls], [27_000_000, 36_000_000, 25_200_000])

    def test_closed_loop_fails_when_the_held_drain_cannot_carry_benign_load(self):
        result, _ = self.closed_loop([(7_000_000, True)])
        self.assertIsInstance(result, RuntimeError)
        self.assertIn('capacity mismatch', str(result))

    def test_telemetry_rejects_stall_and_premature_end(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'case.daemon'
            write_log(path, 100_000, 30_000_000)
            self.module['validate_telemetry'](path, 1.4)
            with self.assertRaisesRegex(RuntimeError, 'duration'):
                self.module['validate_telemetry'](path, 20.)
            # A gap of about a second (saturated single core) is recorded, not fatal.
            path.write_text(path.read_text().replace('t=1500ms', 't=3500ms'))
            self.module['validate_telemetry'](path)
            self.assertEqual(self.module['telemetry_gaps'](path), (2100, 1))
            path.write_text(path.read_text().replace('t=3500ms', 't=7500ms'))
            with self.assertRaisesRegex(RuntimeError, 'stalled for 6100 ms'):
                self.module['validate_telemetry'](path)
            path.write_text(path.read_text().replace('t=7500ms', 't=1300ms'))
            with self.assertRaisesRegex(RuntimeError, 'backwards'):
                self.module['validate_telemetry'](path)

    def test_live_search_includes_full_load_and_repeats_each_overloaded_level(self):
        collect = self.module['collect_attacks']
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = SimpleNamespace(tasks='2', loops=100, min_case_seconds=0,
                                   max_loops=100, max_search_steps=0,
                                   sustained_ms=1000, ring_mib=64, drain_repetitions=3)
            evidence = self.module['Evidence'](root, args)
            evidence.data['resources'].update(full_concurrency=8, physical_concurrency=4)
            calls = []

            def fake_run(results, name, ring_mib, command):
                tasks = int(command[1])
                calls.append(tasks)
                path = results / (name + '.daemon')
                write_log(path, 2_000_000, 30_000_000 if tasks == 2 else 6_000_000)
                return path

            with patch.dict(collect.__globals__, run_case=fake_run):
                _, groups = collect(args, evidence)
            self.assertEqual(calls.count(2), 3)
            self.assertEqual(calls.count(8), 3)
            self.assertEqual(set(groups), {2, 8})

    def test_full_load_without_usable_drain_cannot_be_skipped(self):
        collect = self.module['collect_attacks']
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = SimpleNamespace(tasks='2', loops=100, min_case_seconds=0,
                                   max_loops=100, max_search_steps=0,
                                   sustained_ms=1000, ring_mib=64, drain_repetitions=3)
            evidence = self.module['Evidence'](root, args)
            evidence.data['resources'].update(full_concurrency=8, physical_concurrency=4)

            def fake_run(results, name, ring_mib, command):
                path = results / (name + '.daemon')
                write_log(path, 2_000_000, 30_000_000,
                          used=20_000_000 if command[1] == '2' else 64 * 1024 * 1024)
                return path

            with patch.dict(collect.__globals__, run_case=fake_run):
                with self.assertRaisesRegex(RuntimeError, 'cannot omit this load level'):
                    collect(args, evidence)

    def test_capacity_failure_preserves_existing_profile_and_saves_reason(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            benign, drain = root / 'benign.daemon', root / 'drain.daemon'
            write_log(benign, 100_000, 30_000_000, used=1_000_000)
            write_log(drain, 2_000_000, 1_000_000)
            output = root / 'existing.calibration'
            output.write_text('existing profile must survive\n')
            evidence = root / 'evidence'
            result = subprocess.run([str(CALIBRATOR), '--benign-log', str(benign),
                                     '--drain-log', str(drain), '--output', str(output),
                                     '--results', str(evidence)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn('capacity mismatch under unrestricted scheduling', result.stderr)
            self.assertEqual(output.read_text(), 'existing profile must survive\n')
            summary = json.loads((evidence / 'summary.json').read_text())
            self.assertEqual(summary['status'], 'failed')
            self.assertEqual(summary['rates']['C'], 900_000)

    def test_supplied_logs_produce_valid_v4_profile(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            benign = root / 'benign.daemon'
            write_log(benign, 100_000, 30_000_000, used=1_000_000)
            drains = []
            for number, rate in enumerate((30_000_000, 31_000_000, 32_000_000)):
                path = root / f'drain-{number}.daemon'
                write_log(path, 2_000_000, rate)
                drains.append(path)
            output = root / 'profile.calibration'
            command = [str(CALIBRATOR), '--benign-log', str(benign)]
            for path in drains:
                command.extend(('--drain-log', str(path)))
            command.extend(('--results', str(root / 'evidence'),
                            '--output', str(output)))
            completed = subprocess.run(
                command, cwd=REPO, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True)
            self.assertEqual(completed.returncode, 0, completed.stderr)

            import sys
            sys.path.insert(0, str(REPO))
            from byte_calibration import load
            values = load(output)
            self.assertEqual(values[2], 27_000_000)


if __name__ == '__main__':
    unittest.main()
