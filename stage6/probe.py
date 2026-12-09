"""Measure one diagnostic search in a fresh interpreter on the development host."""
import argparse
from dataclasses import asdict
import json
from pathlib import Path
import resource
import sys
from time import monotonic
from .scheduler import Limits, Search
from verification.common import json_file


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source','kernel','folder'):
        parser.add_argument(name, type=Path)
    opts = parser.parse_args()
    start = monotonic()
    report = Search(opts.source, opts.kernel, opts.folder, Limits()).finish(opts.folder/'diagnostic.aag')
    elapsed = monotonic() - start
    scale = 1 if sys.platform == 'darwin' else 1024
    usage = dict(search_seconds=elapsed, scheduler_peak_rss_bytes=scale*resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                 max_waited_child_peak_rss_bytes=scale*resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
    json_file(opts.folder/'report.json', report)
    print(json.dumps(dict(usage=usage, limits=asdict(Limits()))))


if __name__ == '__main__':
    main()
