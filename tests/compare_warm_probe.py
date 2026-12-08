"""Validate matched controlled reports and show absolute timings before ratios."""
import argparse
import hashlib
import json
from pathlib import Path
import statistics


def load_report(path):
    text = Path(path).read_text(encoding='utf-8-sig')
    try: result = json.loads(text)
    except json.JSONDecodeError:
        rows = [line.partition('WARM_PROBE_REPORT ')[2] for line in text.splitlines() if 'WARM_PROBE_REPORT ' in line]
        if not rows: raise ValueError(f'No controlled report in {path}')
        result = json.loads(rows[-1])
    if not isinstance(result, dict): raise ValueError('Expected one controlled report object')
    return result


def describe(values):
    return {'values': values, 'median': statistics.median(values), 'min': min(values), 'max': max(values)}


def cpu_rows(report):
    rows = [report['initial_cpu_reference'], report['cpu_after_first_tree']]
    for pair in report['paired_repeats']: rows.extend((pair['cpu_before'], pair['cpu_after']))
    return rows


FOLDER_FIELDS = ('files', 'subdirectories', 'logical_bytes', 'reported_allocation_bytes', 'skipped_reparse_points')
EXT4_TOTALS = {'files': 512, 'subdirectories': 16, 'logical_bytes': 2097152,
               'reported_allocation_bytes': 2097152, 'skipped_reparse_points': 0}


def verified_folder_totals(report):
    repeats = report['warm_tree_repeats']
    if not isinstance(repeats, list) or len(repeats) != 2:
        raise ValueError('Require both ordered warm whole-folder repetitions')
    for number, repeat in enumerate(repeats, 1):
        expected = ['ext4', 'ntfs'] if number % 2 else ['ntfs', 'ext4']
        if (type(repeat.get('repeat')) is not int or repeat['repeat'] != number or
            repeat.get('order') != expected or set(repeat['trees']) != {'ext4', 'ntfs'}):
            raise ValueError('Warm whole-folder repetitions are incomplete or not in the required alternating order')
    verified = {}
    for root, initial_key in (('ext4', 'first_ext4_tree'), ('ntfs', 'first_ntfs_tree_after_generation')):
        measurements = [report[initial_key], *[repeat['trees'][root] for repeat in repeats]]
        first = None
        for measurement in measurements:
            totals = {field: measurement['result'][field] for field in FOLDER_FIELDS}
            if any(type(value) is not int or value < 0 for value in totals.values()):
                raise ValueError(f'{root} folder totals must be nonnegative integer counts/bytes')
            required = EXT4_TOTALS if root == 'ext4' else {key: value for key, value in EXT4_TOTALS.items()
                                                          if key != 'reported_allocation_bytes'}
            if any(totals[key] != value for key, value in required.items()):
                raise ValueError(f'{root} folder totals do not match the ordinary 512-file fixture')
            if first is not None and totals != first:
                raise ValueError(f'{root} folder totals changed between initial and warm measurements')
            first = totals
        verified[root] = first
    return verified


def validate(report):
    if report.get('schema') != 1 or report.get('complete') is not True or report.get('elevated') is not False:
        raise ValueError('Require a complete, verified non-elevated controlled report')
    pairs = report['paired_repeats']; count = report['count']
    if len(pairs) < 4 or len(pairs) != report['pairs_requested'] or len(report['selected_paths']) != count:
        raise ValueError('Incomplete paired repeats or distinct sample list')
    if len(set(report['selected_paths'])) != count: raise ValueError('Sample list is not distinct')
    actual_selection = hashlib.sha256('\n'.join(report['selected_paths']).encode('utf-8')).hexdigest()
    if report['selected_paths_sha256'] != actual_selection: raise ValueError('Selected-path hash is invalid')
    digests = set()
    batches = list(report['warm_up'].values())
    for number, pair in enumerate(pairs, 1):
        expected = ['ext4', 'ntfs'] if number % 2 else ['ntfs', 'ext4']
        if pair['order'] != expected: raise ValueError('Root order did not alternate')
        batches.extend(pair['batches'].values())
    for row in batches:
        if (row.get('workload') != 'read-all-hash' or row.get('sha256_in_timed_operation') is not True or
            row['attempts'] != count or row['successes'] != count or row['failed_samples'] or row['error_events'] or
            row['digests_verified_after_operation_timer'] != count or row['bytes_read'] != count * 4096 or
            row['success_latency_us']['count'] != count):
            raise ValueError('A matched batch failed its byte/digest/sample accounting')
        if not row.get('file_digests_set_sha256'): raise ValueError('Missing actual content-digest-set hash')
        digests.add(row['file_digests_set_sha256'])
    if len(digests) != 1: raise ValueError('Actual bytes/paths differ between roots or repeats')
    verified_folder_totals(report)
    return digests.pop()


def summarize(report):
    rows = report['paired_repeats']
    result = {'tag': report.get('tag'), 'pid': report.get('pid'),
              'verified_folder_totals': verified_folder_totals(report),
              'first_ext4_folder_ms': report['first_ext4_tree']['result']['elapsed_ms'],
              'first_ext4_folder_thread_cpu_ms': report['first_ext4_tree']['outer_timer']['thread_cpu_ms'],
              'ntfs_folder_after_generation_ms': report['first_ntfs_tree_after_generation']['result']['elapsed_ms'],
              'file_wall_mean_ms_per_file': {}, 'file_operation_p50_ms': {}, 'stage_p50_ms': {},
              'warm_folder_ms': {}, 'batch_thread_cpu_ms_per_file': {}, 'cpu_controls': {}}
    for root in ('ext4', 'ntfs'):
        result['file_wall_mean_ms_per_file'][root] = describe([row['batches'][root]['wall_mean_ms_per_attempted_file'] for row in rows])
        result['file_operation_p50_ms'][root] = describe([row['batches'][root]['success_latency_us']['p50'] / 1000 for row in rows])
        result['stage_p50_ms'][root] = {stage: describe([row['batches'][root]['successful_stage_latency_us'][stage]['p50'] / 1000 for row in rows])
                                        for stage in ('open', 'read', 'close')}
        result['batch_thread_cpu_ms_per_file'][root] = describe([row['batches'][root]['outer_timer']['thread_cpu_ms'] / report['count'] for row in rows])
        result['warm_folder_ms'][root] = describe([row['trees'][root]['result']['elapsed_ms'] for row in report['warm_tree_repeats']])
    result['within_guest_ext4_ntfs_wall_ratio'] = describe([row['ext4_to_ntfs_wall_mean_ratio'] for row in rows])
    for work in ('python', 'hash'):
        result['cpu_controls'][work] = {metric: describe([row[work][metric] for row in cpu_rows(report)])
                                       for metric in ('wall_ms', 'thread_cpu_ms', 'process_cpu_ms')}
    result['cpu_variation'] = report['cpu_variation']
    return result


def compare(baseline, candidate):
    before_digest, after_digest = validate(baseline), validate(candidate)
    controls = ('manifest_sha256', 'selected_paths_sha256', 'selected_paths', 'count', 'seed',
                'script_sha256', 'benchmark_script_sha256', 'tree_script_sha256')
    for key in controls:
        if baseline[key] != candidate[key]: raise ValueError(f'Mismatched control: {key}')
    if before_digest != after_digest: raise ValueError('Content digest sets differ between packages')
    cpu_configs = set()
    for report in (baseline, candidate):
        for row in cpu_rows(report):
            cpu_configs.add((row['python_iterations'], row['python_result'], row['hash_rounds'], row['hash_bytes_per_round'], row['hash_result']))
    if len(cpu_configs) != 1: raise ValueError('CPU work/results differ between packages')
    first, second = summarize(baseline), summarize(candidate)
    scale = {}
    for root in ('ext4', 'ntfs'):
        old = first['file_wall_mean_ms_per_file'][root]['median']
        scale[root + '_file_wall'] = second['file_wall_mean_ms_per_file'][root]['median'] / old if old else None
    for work in ('python', 'hash'):
        old = first['cpu_controls'][work]['wall_ms']['median']
        scale['cpu_' + work + '_wall'] = second['cpu_controls'][work]['wall_ms']['median'] / old if old else None
    return {'matched_controls': True, 'actual_content_digest_set_sha256': before_digest,
            'verified_ext4_totals': first['verified_folder_totals']['ext4'],
            'baseline': first, 'candidate': second, 'candidate_to_baseline_absolute_median_scale': scale,
            'performance_claim': False,
            'interpretation': ['Inspect absolute ext4, NTFS and CPU timings before any ratio.',
                               'Similar NTFS/CPU scaling is a shared-control warning; it does not establish a filesystem-specific gain.',
                               'First ext4 folder and post-generation NTFS folder do not have matched cold-cache states.',
                               'Package, VM geometry, host load and unchanged fixture bytes require the separate runner evidence.']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', required=True, type=Path); parser.add_argument('--candidate', required=True, type=Path)
    parser.add_argument('--report', type=Path); args = parser.parse_args()
    if args.report and args.report.resolve() in (args.baseline.resolve(), args.candidate.resolve()):
        parser.error('Write comparison separately from input reports')
    try: result = compare(load_report(args.baseline), load_report(args.candidate))
    except (ValueError, KeyError) as error: parser.exit(1, str(error) + '\n')
    for name in ('baseline', 'candidate'):
        row = result[name]; values = row['file_wall_mean_ms_per_file']
        print(f"{name} first_ext4_folder_ms={row['first_ext4_folder_ms']:.3f} "
              f"warm_file_ms_per_file ext4={values['ext4']['median']:.5f} ntfs={values['ntfs']['median']:.5f} "
              f"within_guest_ratio={row['within_guest_ext4_ntfs_wall_ratio']['median']:.3f}")
        print(f"{name} CPU_wall_ms python={row['cpu_controls']['python']['wall_ms']['median']:.3f} "
              f"hash={row['cpu_controls']['hash']['wall_ms']['median']:.3f}")
    if args.report: args.report.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print('CONTROLLED_WARM_COMPARISON ' + json.dumps(result))


if __name__ == '__main__': main()
