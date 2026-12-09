"""Exercise the deterministic size, region, work and restart bounds."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from equivalence.qualification.fixtures import aag
from equivalence.process import Run
from verification.common import json_file, require
from . import search
from .qualify import chain, directory


def run_limits(parent, build, arm='b3'):
    def run(name, data, limits=None):
        folder = directory(parent/name)
        source, basic, output = (folder/p for p in ('original.aag','b2.aag','diagnostic.aag'))
        source.write_bytes(data)
        Run.clean(Run(folder).process('basic',[build/'aig-candidate',source,basic],10))
        with patch.dict(search.LIMITS,limits or {}):
            report=search.search(arm,basic,output,build/'aig-trial',folder,64)
        require(report['optimization_status']=='BUDGET_LIMITED', 'unreported budget '+name)
        return report
    # A distinct complemented predecessor keeps this long two-input chain in B2.
    gates=[(2,4)]+[(2*(k+2)+1,2) for k in range(1,511)]
    large=run('size',aag(2,gates,[1026]))
    require(large['stop']=='graph_units' and large['evaluations']==0, 'graph budget ignored')
    if arm=='b3':
        short=run('work',chain(7),{'work':1})
        require(short['stop']=='work' and short['evaluations']==0, 'work limit ignored')
        bounded=run('sweep',chain(7),{'sweeps':1})
        require(bounded['sweeps']==bounded['accepted']==1 and bounded['stop']=='accepted_or_sweeps','restart limit')
        long_chain=run('frontier',chain(70))
        require(long_chain['counters']['oversize_regions']>0, 'region bound ignored')
        reports = [large,short,bounded,long_chain]
    else:
        reports = [large]
    json_file(parent/'limits.json',reports)
    return reports
