"""Pure/control-path tests: no guest launch, native mount, or physical media."""
import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_warm_probe as probe
import compare_warm_probe as comparator


class FakeFiles:
    def __init__(self): self.opened = []; self.last = b''
    def open(self, path): self.opened.append(path); return [path, 0], None
    def read(self, handle, count):
        self.last = b'abc'[handle[1]:handle[1]+count]; handle[1] += len(self.last)
        return len(self.last), None
    def data(self, count): return self.last[:count]
    def close(self, handle): return None


class ControlledProbeTests(unittest.TestCase):
    def test_cpu_and_clock_metadata(self):
        clocks = probe.Clocks(); payload = b'fixed'
        one = probe.cpu_probe(clocks, payload, iterations=10, hash_rounds=2)
        two = probe.cpu_probe(clocks, payload, iterations=10, hash_rounds=2)
        self.assertEqual(one['python_result'], two['python_result'])
        self.assertEqual(one['hash_result'], hashlib.sha256(payload).hexdigest())
        for kind in ('python', 'hash'):
            for name in ('wall_ms', 'thread_cpu_ms', 'process_cpu_ms'):
                self.assertGreaterEqual(one[kind][name], 0)
            self.assertIn('system_wall_ms', one[kind]); self.assertIn('uptime_wall_ms', one[kind])

    def test_four_pairs_alternate_and_match_bytes(self):
        backend = FakeFiles(); paths = ['a.bin', 'b.bin']
        expected = {name: hashlib.sha256(b'abc').hexdigest() for name in paths}
        with contextlib.redirect_stdout(io.StringIO()):
            rows = probe.paired_batches(backend, {'ext4':Path('ext4'), 'ntfs':Path('ntfs')}, paths,
                expected, 4, probe.Clocks(), b'cpu', {'iterations':10,'hash_rounds':1})
        self.assertEqual([row['order'] for row in rows], [['ext4','ntfs'],['ntfs','ext4']] * 2)
        self.assertEqual(len(backend.opened), 16)
        for row in rows:
            hashes = []
            for result in row['batches'].values():
                self.assertEqual(result['successes'], 2); self.assertEqual(result['bytes_read'], 6)
                self.assertEqual(result['digests_verified_after_operation_timer'], 2)
                self.assertIn('thread_cpu_ms', result['outer_timer'])
                hashes.append(result['file_digests_set_sha256'])
            self.assertEqual(hashes[0], hashes[1])
        with self.assertRaises(ValueError):
            probe.paired_batches(backend, {}, [], {}, 3, probe.Clocks(), b'cpu')

    def test_control_reproduces_generator_manifest(self):
        build = probe.bench.BUILD.resolve(); build.mkdir(exist_ok=True)
        temporary = tempfile.TemporaryDirectory(prefix='warm-unit-',dir=build)
        root = Path(temporary.name).resolve()
        try:
            self.assertTrue(root.is_relative_to(build))
            original = probe.bench.prepare(root/'original', root/'original.json', files=4, fanout=2, file_bytes=4096)
            reproduced = probe.prepare_control(root/'control', original, root/'control.json')
            self.assertEqual(original['sha256'], reproduced['sha256'])
            self.assertEqual(original['paths'], reproduced['paths'])
        finally:
            self.assertTrue(root.resolve().is_relative_to(build)); temporary.cleanup()

    def test_guest_guard_precedes_any_fixture_access(self):
        args = SimpleNamespace(ext4_root=r'R:\private\bench')
        with patch.object(probe.bench, 'disposable_guest', return_value=False), self.assertRaises(ValueError):
            probe.execute(args)

    def test_noise_is_advisory_only(self):
        rows = [{'cpu_before':{'python':{'wall_ms':1},'hash':{'wall_ms':2}},
                 'cpu_after':{'python':{'wall_ms':2},'hash':{'wall_ms':2}}}]
        result = probe.variation(rows)
        self.assertTrue(result['python']['variation_above_25_percent'])
        self.assertFalse(result['hash']['variation_above_25_percent'])
        self.assertIn('not a significance test', result['advisory_only'])


def sample_report(scale=1):
    paths = ['a.bin','b.bin']
    cpu = {'python_iterations':1,'python_result':1,'hash_rounds':1,'hash_bytes_per_round':1,'hash_result':'a'*64,
           'python':{'wall_ms':10*scale,'thread_cpu_ms':9*scale,'process_cpu_ms':9*scale},
           'hash':{'wall_ms':20*scale,'thread_cpu_ms':19*scale,'process_cpu_ms':19*scale}}
    def batch(factor):
        return {'workload':'read-all-hash','sha256_in_timed_operation':True,'attempts':2,'successes':2,
                'failed_samples':0,'error_events':0,'digests_verified_after_operation_timer':2,'bytes_read':8192,
                'success_latency_us':{'count':2,'p50':factor*1000},'file_digests_set_sha256':'b'*64,
                'wall_mean_ms_per_attempted_file':factor,
                'successful_stage_latency_us':{name:{'p50':factor*100} for name in ('open','read','close')},
                'outer_timer':{'thread_cpu_ms':factor}}
    folder = {'result':{'files':512,'subdirectories':16,'logical_bytes':2097152,
                         'reported_allocation_bytes':2097152,'skipped_reparse_points':0,'elapsed_ms':5*scale},
              'outer_timer':{'thread_cpu_ms':4*scale}}
    return {'schema':1,'complete':True,'elevated':False,'count':2,'seed':7,'pairs_requested':4,'selected_paths':paths,
            'selected_paths_sha256':hashlib.sha256('\n'.join(paths).encode()).hexdigest(),
            **{name:'c'*64 for name in ('manifest_sha256','script_sha256','benchmark_script_sha256','tree_script_sha256')},
            'first_ext4_tree':copy.deepcopy(folder),'first_ntfs_tree_after_generation':copy.deepcopy(folder),
            'warm_tree_repeats':[{'repeat':number,'order':['ext4','ntfs'] if number%2 else ['ntfs','ext4'],
                                  'trees':{'ext4':copy.deepcopy(folder),'ntfs':copy.deepcopy(folder)}} for number in (1,2)],
            'warm_up':{'ext4':batch(2*scale),'ntfs':batch(.2*scale)},
            'initial_cpu_reference':copy.deepcopy(cpu),'cpu_after_first_tree':copy.deepcopy(cpu),
            'paired_repeats':[{'order':['ext4','ntfs'] if number%2 else ['ntfs','ext4'],
                               'batches':{'ext4':batch(2*scale),'ntfs':batch(.2*scale)},
                               'cpu_before':copy.deepcopy(cpu),'cpu_after':copy.deepcopy(cpu),
                               'ext4_to_ntfs_wall_mean_ratio':10} for number in range(1,5)],'cpu_variation':{}}


class ComparatorTests(unittest.TestCase):
    def test_matched_controls_show_absolute_shared_scaling(self):
        result = comparator.compare(sample_report(), sample_report(5))
        self.assertFalse(result['performance_claim']); self.assertTrue(result['matched_controls'])
        self.assertEqual(result['baseline']['file_wall_mean_ms_per_file']['ext4']['median'],2)
        self.assertEqual(result['candidate']['file_wall_mean_ms_per_file']['ntfs']['median'],1)
        self.assertTrue(all(value==5 for value in result['candidate_to_baseline_absolute_median_scale'].values()))
        self.assertEqual(result['verified_ext4_totals'], comparator.EXT4_TOTALS)

    def test_control_and_digest_mismatches_refused(self):
        for field in ('manifest_sha256','script_sha256'):
            altered = sample_report(); altered[field]='d'*64
            with self.subTest(field=field), self.assertRaises(ValueError): comparator.compare(sample_report(),altered)
        altered=sample_report();altered['paired_repeats'][0]['batches']['ntfs']['file_digests_set_sha256']='d'*64
        with self.assertRaises(ValueError): comparator.compare(sample_report(),altered)
        altered=sample_report();altered['selected_paths_sha256']='0'*64
        with self.assertRaises(ValueError): comparator.validate(altered)

    def test_failed_or_non_alternating_runs_refused(self):
        altered=sample_report();altered['paired_repeats'][0]['batches']['ext4']['failed_samples']=1
        with self.assertRaises(ValueError): comparator.validate(altered)
        altered=sample_report();altered['paired_repeats'][1]['order']=['ext4','ntfs']
        with self.assertRaises(ValueError): comparator.validate(altered)

    def test_both_ordered_whole_folder_repetitions_required(self):
        for count in (0,1,3):
            altered=sample_report(); original=altered['warm_tree_repeats']
            altered['warm_tree_repeats']=(original*2)[:count]
            with self.subTest(count=count), self.assertRaises(ValueError): comparator.validate(altered)
        for change in ('order','repeat','root'):
            altered=sample_report(); repeat=altered['warm_tree_repeats'][1]
            if change=='order': repeat['order']=['ext4','ntfs']
            elif change=='repeat': repeat['repeat']=1
            else: del repeat['trees']['ntfs']
            with self.subTest(change=change), self.assertRaises(ValueError): comparator.validate(altered)

    def test_every_folder_measurement_has_exact_fixture_totals(self):
        replacements={'files':511,'subdirectories':15,'logical_bytes':2093056,
                      'reported_allocation_bytes':2093056,'skipped_reparse_points':1}
        for root, initial_key in (('ext4','first_ext4_tree'),('ntfs','first_ntfs_tree_after_generation')):
            for phase in ('initial',0,1):
                for field,value in replacements.items():
                    if root=='ntfs' and field=='reported_allocation_bytes': continue
                    altered=sample_report()
                    measured=altered[initial_key] if phase=='initial' else altered['warm_tree_repeats'][phase]['trees'][root]
                    measured['result'][field]=value
                    with self.subTest(root=root,phase=phase,field=field), self.assertRaises(ValueError): comparator.validate(altered)
        for invalid in (True,512.0,-1):
            altered=sample_report();altered['first_ext4_tree']['result']['files']=invalid
            with self.subTest(invalid=invalid), self.assertRaises(ValueError): comparator.validate(altered)

    def test_ntfs_allocation_is_compared_only_within_its_root(self):
        baseline,candidate=sample_report(),sample_report(5)
        for report, allocation in ((baseline,1048576),(candidate,3145728)):
            report['first_ntfs_tree_after_generation']['result']['reported_allocation_bytes']=allocation
            for repeat in report['warm_tree_repeats']:
                repeat['trees']['ntfs']['result']['reported_allocation_bytes']=allocation
        result=comparator.compare(baseline,candidate)
        self.assertEqual(result['baseline']['verified_folder_totals']['ntfs']['reported_allocation_bytes'],1048576)
        self.assertEqual(result['candidate']['verified_folder_totals']['ntfs']['reported_allocation_bytes'],3145728)
        candidate['warm_tree_repeats'][1]['trees']['ntfs']['result']['reported_allocation_bytes']+=4096
        with self.assertRaises(ValueError): comparator.validate(candidate)


if __name__ == '__main__': unittest.main(verbosity=2)
