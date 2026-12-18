# Licensed to Elasticsearch B.V. under one or more contributor
# license agreements. See the NOTICE file distributed with
# this work for additional information regarding copyright
# ownership. Elasticsearch B.V. licenses this file to you under
# the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# 	http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

"""Test case mixin classes."""

import hashlib
import itertools
import json
import math
import os
import subprocess
import sys
import textwrap
import time
import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta
from functools import partial
from pathlib import Path
from typing import ClassVar

from geneve.events_emitter import SourceEvents
from geneve.utils import batched, dirs, load_schema, random, resource

from . import jupyter

__all__ = (
    "OnlineTestCase",
    "QueryTestCase",
    "SeededTestCase",
    "SignalsTestCase",
    "assertReportUnchanged",
)

root_dir = Path(__file__).parent.parent
data_dir = root_dir / "tests" / "data"
config_file = Path(__file__).parent / "config.yaml"


def get_test_verbosity():
    env_verbose = int(os.getenv("TEST_VERBOSITY") or 0)
    cmd_verbose = sum(arg.count("v") for arg in sys.argv if arg.startswith("-") and not arg.startswith("--"))
    return cmd_verbose or env_verbose


verbose = get_test_verbosity()


@contextmanager
def tempenv(env):
    orig_env = {}
    for name, value in env.items():
        if name in os.environ:
            orig_env[name] = os.environ[name]
            if value is None:
                del os.environ[name]
        if value is not None:
            os.environ[name] = value
    try:
        yield
    finally:
        os.environ.update(orig_env)
        for name in set(env) - set(orig_env):
            os.environ.pop(name, None)


@contextmanager
def http_server(directory, timeout=10):
    from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    port = random.randint(1024, 65535)
    handler = partial(SimpleHTTPRequestHandler, directory=directory)
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    thread = Thread(target=server.serve_forever)
    thread.start()

    try:
        yield server
    finally:
        server.server_close()
        server.shutdown()
        thread.join(timeout=timeout)


def get_default_stack_version():
    """Highest stack version known to the test config, as `major.minor.0`."""
    versions = load_config()["emitter_rules"]["rules_versions"]
    major_minor = max((v for v in versions if v != "serverless"), key=lambda v: tuple(int(x) for x in v.split(".")))
    return f"{major_minor}.0"


def get_stack_version():
    version = os.getenv("TEST_STACK_VERSION", None)

    if version == "serverless":
        return version

    if version is None:
        version = get_default_stack_version()

    import semver

    return semver.VersionInfo.parse(version)


def get_test_schema_uri():
    return os.getenv("TEST_SCHEMA_URI") or "https://github.com/elastic/ecs/archive/refs/heads/main.tar.gz"


def get_rules_package_uri(rules_version):
    """Exactly this version of the rules package, whatever the test environment says.

    Story drafts are written against one package version and load that one.
    """
    return f"https://epr.elastic.co/package/security_detection_engine/{rules_version}"


def get_test_rules_uri(rules_version=None, kibana_version=None):
    uri = os.getenv("TEST_DETECTION_RULES_URI")
    if uri:
        return uri
    if rules_version:
        return f"https://epr.elastic.co/package/security_detection_engine/{rules_version}"
    if kibana_version:
        if str(kibana_version) == "serverless":
            return "https://epr.elastic.co/search?package=security_detection_engine"
        else:
            if str(kibana_version).endswith("-SNAPSHOT"):
                kibana_version = str(kibana_version)[: -len("-SNAPSHOT")]
            return f"https://epr.elastic.co/search?package=security_detection_engine&kibana.version={kibana_version}"
    return "https://github.com/elastic/detection-rules/archive/refs/heads/main.tar.gz"


def load_config():
    from ruamel.yaml import YAML

    with open(config_file) as f:
        yaml = YAML(typ="safe")
        return yaml.load(f)


def load_test_schema():
    return load_schema(get_test_schema_uri(), "generated/ecs/ecs_flat.yml", root_dir)


def get_rule_by_id(rules, rule_id):
    for rule in rules:
        if rule["id"] == rule_id:
            return rule
    raise KeyError(f"cannot to find rule by id: {rule_id}")


def parse_interval(interval):
    """Convert a Kibana schedule interval such as `180s`, `5m` or `1h` to seconds."""
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    return int(interval[:-1]) * units[interval[-1]]


def get_rule_test_data(rules, rule_id):
    return get_rule_by_id(rules, rule_id)[".test_private"]


def filter_out_test_data(rules):
    return [{k: v for k, v in rule.items() if k != ".test_private"} for rule in rules]


def diff_files(first, second):
    with subprocess.Popen(("diff", "-u", first, second), stdout=subprocess.PIPE) as p:
        try:
            out = p.communicate(timeout=30)[0]
        except subprocess.TimeoutExpired:
            p.kill()
            out = p.communicate()[0]
    return out.decode("utf-8")


def flat_walk(doc, path=None):
    if path is None:
        path = []
    for k, v in doc.items():
        if isinstance(v, dict):
            yield from flat_walk(v, path + [k])
        else:
            yield ".".join(path + [k])


def assertIdenticalFiles(tc, first, second):
    with open(first) as f:
        first_hash = hashlib.sha256(f.read().encode("utf-8")).hexdigest()
    with open(second) as f:
        second_hash = hashlib.sha256(f.read().encode("utf-8")).hexdigest()
    msg = None if verbose < 2 else "\n" + diff_files(first, second)
    tc.assertEqual(first_hash, second_hash, msg=msg)


def assertReportUnchanged(tc, nb, report):
    filename = root_dir / "tests" / "reports" / report
    old_filename = Path("{:s}.old{:s}".format(*os.path.splitext(filename)))
    new_filename = Path("{:s}.new{:s}".format(*os.path.splitext(filename)))
    if filename.exists():
        filename.rename(old_filename)
    jupyter.random.seed(report)
    nb.save(filename)
    if old_filename.exists():
        filename.rename(new_filename)
        old_filename.rename(filename)
        with tc.subTest(os.path.join("tests", "reports", report)):
            assertIdenticalFiles(tc, filename, new_filename)
            os.unlink(new_filename)


class SeededTestCase:
    """Make repeatable random choices in unit tests."""

    @classmethod
    def setUpClass(cls):
        cls.__saved_state = random.getstate()
        random.seed("setUpClass")
        super().setUpClass()

    @classmethod
    def tearDownClass(cls):
        random.seed("tearDownClass")
        super().tearDownClass()
        random.setstate(cls.__saved_state)

    def setUp(self):
        random.seed("setUp")
        super().setUp()

    def tearDown(self):
        random.seed("tearDown")
        super().tearDown()

    def subTest(self, *args, **kwargs):
        random.seed(kwargs.pop("seed", "subTest"))
        return super().subTest(*args, **kwargs)


class QueryTestCase:
    stack_version = get_stack_version()

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.schema = load_test_schema()

    @classmethod
    def query_cell(cls, query, output, count=1, **kwargs):
        count = "" if count == 1 else f", count={count}"
        source = "emit('''\n    " + query.strip() + f"\n'''{count})"
        if not isinstance(output, str):
            output = "[[" + "],\n [".join(",\n  ".join(str(doc) for doc in branch) for branch in output) + "]]"
        return jupyter.Code(source, output, **kwargs)

    def subTest(self, query, **kwargs):
        return super().subTest(query, **kwargs, seed=query)

    def assertQuery(self, query, docs, *, count=1, corpus=None):
        se = SourceEvents(self.schema, corpus=corpus)
        se.stack_version = self.stack_version
        se.add_query(query, meta=query)
        branches = se.emit(timestamp=False, complete=True, count=count)
        _docs = [[event.doc for event in branch] for branch in branches]
        self.assertEqual(docs, _docs)


class OnlineTestCase:
    """Use Elasticsearch and Kibana in unit tests."""

    index_template = "geneve-ut"

    @classmethod
    def get_version(cls):
        if cls.serverless:
            return "serverless"

        import semver

        return semver.VersionInfo.parse(cls.kb.status()["version"]["number"])

    @classmethod
    def setUpClass(cls):
        super().setUpClass()

        from geneve.stack.prober_geneve_test_env import GeneveTestEnvStack

        stack = GeneveTestEnvStack()
        stack.connect()

        if not stack.es.ping():
            raise unittest.SkipTest(f"Could not reach Elasticsearch: {stack.es}")
        if not stack.kb.ping():
            raise unittest.SkipTest(f"Could not reach Kibana: {stack.kb}")

        if verbose:
            print("\n".join(stack.info()))

        stack.kb.create_siem_index()
        cls.siem_index_name = stack.kb.get_siem_index()["name"]

        build_flavor = stack.es.info()["version"].get("build_flavor")
        cls.serverless = build_flavor == "serverless"

        cls.es = stack.es
        cls.kb = stack.kb

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()

        cls.kb.close()
        cls.es.close()

    def setUp(self):
        super().setUp()

        from elasticsearch import exceptions

        self.kb.delete_all_detection_engine_rules()

        if self.es.indices.exists_index_template(name=self.index_template):
            self.es.indices.delete_index_template(name=self.index_template)

        kwargs = {
            "index": self.siem_index_name,
            "query": {"match_all": {}},
        }
        try:
            self.es.delete_by_query(**kwargs)
        except exceptions.NotFoundError:
            pass


class SignalsTestCase:
    """Generate documents, load rules and documents, check triggered signals in unit tests."""

    multiplying_factor = int(os.getenv("TEST_SIGNALS_MULTI") or 0) or 1
    test_tags: ClassVar[list] = ["Geneve"]
    corpus_file = None

    def tearDown(self):
        if self.corpus_file:
            self.corpus_file.close()
        super().tearDown()

    def load_corpus(self):
        corpus = None
        corpus_fields = set()

        corpus_uri = os.getenv("TEST_CORPUS_URI")
        if corpus_uri:
            if verbose:
                sys.stderr.write("\n  Loading corpus: ")
                sys.stderr.flush()

            with resource(corpus_uri, cachedir=dirs.cache) as corpus_file:
                self.corpus_file = open(corpus_file, "r")  # noqa: SIM115

                def reader(*, wrap_around):
                    import mmap

                    with mmap.mmap(self.corpus_file.fileno(), 0, prot=mmap.PROT_READ) as mm:
                        while True:
                            mm.seek(0)
                            while line := mm.readline():
                                yield json.loads(line)
                            if not wrap_around:
                                break

                count = 0
                fields = set()
                for doc in reader(wrap_around=False):
                    fields |= set(flat_walk(doc))
                    if count % 100000 == 0:
                        sys.stderr.write(f"{count} ")
                        sys.stderr.flush()
                    count += 1

                corpus = reader(wrap_around=True)
                corpus_fields = fields

            if verbose:
                if count % 100000:
                    sys.stderr.write(f"{count} ")
                sys.stderr.write(f"docs, {len(fields)} fields")
                sys.stderr.flush()

        return corpus, corpus_fields

    def generate_docs_and_mappings(self, rules, asts):
        corpus, corpus_fields = self.load_corpus()

        schema = load_test_schema()
        se = SourceEvents(schema, corpus=corpus)
        se.stack_version = self.get_version()

        if verbose and verbose <= 2:
            sys.stderr.write("\n  Parsing rules: ")
            sys.stderr.flush()

        roots = []
        num_docs = 0
        for i, (rule, ast) in enumerate(zip(rules, asts)):
            if verbose and verbose <= 2 and i % 100 == 0:
                sys.stderr.write(f"{len(rules) - i} ")
                sys.stderr.flush()

            with self.subTest(rule["query"]):
                try:
                    root = se.add_ast(ast)
                    num_docs += sum(len(branch) for branch in root) * self.multiplying_factor
                    roots.append((root, rule))
                except Exception as e:  # noqa: BLE001
                    rule["enabled"] = False
                    if verbose > 2:
                        sys.stderr.write(f"{e!s}\n")
                        sys.stderr.flush()

        if verbose and verbose <= 2:
            sys.stderr.write("0 ")
            sys.stderr.flush()

        def bulk():
            for root, rule in roots:
                events = se.emit(root, complete=True, count=self.multiplying_factor)

                doc_count = 0
                for event in itertools.chain(*events):
                    yield json.dumps({"create": {"_index": rule["index"][0], "_id": doc_count}})
                    yield json.dumps(event.doc)
                    if verbose > 2:
                        sys.stderr.write(json.dumps(event.doc, sort_keys=True) + "\n")
                        sys.stderr.flush()
                    doc_count += 1

                rule[".test_private"]["branch_count"] = len(root) * self.multiplying_factor
                rule[".test_private"]["doc_count"] = doc_count

        return (bulk(), num_docs, se.mappings(extra_fields=corpus_fields))

    def load_bulk_chunk(self, operations, attempts=5):
        """Send one bulk request, tell if it had to be replayed.

        Replaying is safe: the operations are `create` with deterministic ids, the
        documents indexed by a timed out attempt are rejected with status 409.
        """
        from elasticsearch import exceptions

        for attempt in range(attempts):
            try:
                ret = self.es.options(request_timeout=30).bulk(operations=operations)
            except exceptions.ConnectionTimeout:
                if attempt == attempts - 1:
                    raise
                continue
            except exceptions.ApiError as e:
                if e.status_code != 429 or attempt == attempts - 1:
                    raise
                retry_after = e.meta.headers.get("Retry-After")
                time.sleep(float(retry_after) if retry_after else 1 + attempt)
                continue
            # the request may be accepted but its items rejected under indexing pressure
            if attempt < attempts - 1 and any(item["create"]["status"] == 429 for item in ret["items"]):
                time.sleep(1 + attempt)
                continue
            return ret, attempt > 0

    def load_bulk(self, bulk, docs_to_go, cells, *, docs_chunk_size, workers=8):
        """Send the bulk in chunks, with up to `workers` requests in flight.

        The generation goes on in this thread, with at most `2 * workers` chunks
        waiting to be sent: memory stays bounded, the workers never starve. The
        results are processed in generation order, so the report is deterministic.
        """
        from collections import deque
        from concurrent.futures import ThreadPoolExecutor

        # for each doc there are two lines in the bulk: the operation and the doc itself
        bulk_chunk_size = docs_chunk_size * 2

        num_chunks = math.ceil(docs_to_go / docs_chunk_size)
        prev_report_chunk = 0

        def handle(i, future):
            nonlocal docs_to_go, prev_report_chunk
            ret, replayed = future.result()
            for item in ret["items"]:
                if item["create"]["status"] != 201 and not (replayed and item["create"]["status"] == 409):
                    cells.append(jupyter.Markdown(str(item["create"])))
                    if verbose > 1:
                        sys.stderr.write(f"{item['create']!s}\n")
                        sys.stderr.flush()
            if verbose:
                docs_to_go -= len(ret["items"])
                nth_chunk = int(i / num_chunks * 14)  # 14 is just an arbitray number to give enough updates
                if nth_chunk != prev_report_chunk or i == num_chunks - 1:
                    prev_report_chunk = nth_chunk
                    sys.stderr.write(f"{docs_to_go} ")
                    sys.stderr.flush()

        in_flight = deque()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            try:
                for i, chunk in enumerate(batched(bulk, bulk_chunk_size)):
                    if len(in_flight) >= 2 * workers:
                        handle(*in_flight.popleft())
                    in_flight.append((i, pool.submit(self.load_bulk_chunk, "\n".join(chunk))))
                while in_flight:
                    handle(*in_flight.popleft())
            finally:
                for _, future in in_flight:
                    future.cancel()

    def load_rules_and_docs(self, rules, asts, *, docs_chunk_size=500, rules_chunk_size=50):
        bulk, docs_to_go, mappings = self.generate_docs_and_mappings(rules, asts)

        if verbose:
            sys.stderr.write("\n  Deleting any unit-test indices: ")
            sys.stderr.flush()
        # one request for all the rules' indices, other tests may own indices under the same prefix
        prefix = f"{self.index_template}-"
        rules_indices = {index for rule in rules for index in rule["index"]}
        patterns = [f"{prefix}*"] + sorted(index for index in rules_indices if not index.startswith(prefix))
        indices = [index for index in self.es.indices.get(index=patterns, ignore_unavailable=True) if index in rules_indices]
        indices_to_go = len(indices)
        if verbose:
            sys.stderr.write(f"{indices_to_go} ")
            sys.stderr.flush()
        for batch in batched(indices, 100):
            self.es.indices.delete(index=batch)
            indices_to_go -= len(batch)
            if verbose:
                sys.stderr.write(f"{indices_to_go} ")
                sys.stderr.flush()

        kwargs = {
            "name": self.index_template,
            "template": {
                "mappings": mappings,
            },
        }
        self.es.cluster.put_component_template(**kwargs)

        kwargs = {
            "name": self.index_template,
            "index_patterns": [f"{self.index_template}-*"],
            "composed_of": [self.index_template],
        }
        if not self.serverless:
            kwargs.setdefault("template", {}).setdefault("settings", {}).update(
                {
                    "number_of_shards": 1,
                    "number_of_replicas": 0,
                    "max_result_window": 50000,
                }
            )
        self.es.indices.put_index_template(**kwargs)

        with self.nb.chapter("## Rejected documents") as cells:
            if verbose:
                sys.stderr.write(f"\n  Loading documents: {docs_to_go} ")
                sys.stderr.flush()
            self.load_bulk(bulk, docs_to_go, cells, docs_chunk_size=docs_chunk_size)

        if verbose:
            rules_to_go = len(rules)
            sys.stderr.write(f"\n  Loading rules: {rules_to_go} ")
            sys.stderr.flush()
        for chunk in batched(rules, rules_chunk_size):
            self.kb.create_detection_engine_rules(filter_out_test_data(chunk))
            if verbose:
                rules_to_go -= len(chunk)
                sys.stderr.write(f"{rules_to_go} ")
                sys.stderr.flush()

        pending = {}
        for rule_id, created_rule in self.kb.find_detection_engine_rules(len(rules)).items():
            for rule in rules:
                if rule["rule_id"] == created_rule["rule_id"]:
                    rule["id"] = rule_id
                    if rule["enabled"]:
                        pending[rule_id] = created_rule
                    break
        return pending

    def wait_for_rules(self, pending, max_rules, timeout=300, idle_timeout=180, max_wait=1800, sleep=5, margin=60):
        """Wait for the pending rules' first execution result.

        A rule only leaves `pending` once `check_rules` records a success or
        failure for it. On a backlogged Task Manager (more scheduled work than
        the cluster's configured capacity can sustain) rules may simply queue
        for a long time before their first execution even starts, which is not
        the same as them being stuck or broken. As long as rules keep leaving
        `pending`, the wait keeps sliding forward by `idle_timeout`; it only
        gives up once a full `idle_timeout` passes without any further rule
        completing, bounded overall by `max_wait` as a safety net against a
        truly stuck cluster.
        """
        deadline = time.time() + timeout
        idle_deadline = time.time() + idle_timeout
        hard_deadline = time.time() + max_wait
        pending_count = len(pending)
        successful = {}
        failed = {}
        timed_out = set()
        if verbose:
            sys.stderr.write("\n  Waiting for rules execution: ")
            sys.stderr.flush()
        while time.time() < hard_deadline and (time.time() < deadline or time.time() < idle_deadline):
            if verbose:
                sys.stderr.write(f"{len(pending)} ")
                sys.stderr.flush()
            deadline = max(deadline, self.check_rules(pending, successful, failed, max_rules, timed_out, margin))
            if len(pending) != pending_count:
                pending_count = len(pending)
                idle_deadline = time.time() + idle_timeout
            if pending:
                time.sleep(sleep)
            else:
                break
        if verbose:
            sys.stderr.write(f"{len(pending)} ")
            sys.stderr.flush()
        return successful, failed

    def check_rules(self, pending, successful, failed, max_rules, timed_out=None, margin=60):
        """Check the pending rules, tell until when it is worth waiting for them.

        A rule whose execution was cancelled by the rule type timeout gets a second
        chance: its next execution comes one `interval` later and may well succeed.
        """
        deadline = 0
        for rule_id, rule in self.kb.find_detection_engine_rules(max_rules).items():
            if "execution_summary" not in rule:
                continue
            if rule_id not in pending:
                continue

            last_execution = rule["execution_summary"]["last_execution"]
            if last_execution["status"] == "succeeded":
                self.handle_rule_success(rule_id, pending, successful, failed)
            elif last_execution["status"] in ("failed", "partial failure"):
                self.handle_rule_failure(rule_id, failed, last_execution["message"])
                if timed_out is None or rule_id in timed_out or "interval" not in rule:
                    continue
                if "execution cancelled due to timeout" in last_execution["message"]:
                    timed_out.add(rule_id)
                    deadline = max(deadline, time.time() + parse_interval(rule["interval"]) + margin)
        return deadline

    def handle_rule_success(self, rule_id, pending, successful, failed):
        del pending[rule_id]
        successful[rule_id] = None
        failed.pop(rule_id, None)

    def handle_rule_failure(self, rule_id, failed, message):
        if verbose > 1:
            sys.stderr.write(f"rule failure:\n  {rule_id}\n  {message}")
            sys.stderr.flush()
        failed.setdefault(rule_id, set()).add(f"SDE says:\n> {message}")

    def check_docs(self, rule):
        kwargs = {
            "index": ",".join(rule["index"]),
            "query": {"match_all": {}},
            "sort": {
                "@timestamp": {"order": "asc"},
            },
            "size": rule[".test_private"]["doc_count"],
        }
        ret = self.es.search(**kwargs)
        return [hit["_source"] for hit in ret["hits"]["hits"]]

    def get_signals_per_rule(self, rules):
        body = {
            "size": 0,
            "query": {
                "bool": {
                    "must_not": [
                        {"exists": {"field": "signal.rule.building_block_type"}},
                    ]
                }
            },
            "aggs": {
                "signals_per_rule": {
                    "terms": {
                        "field": "signal.rule.id",
                        "size": 10000,
                    }
                }
            },
        }
        ret = self.kb.search_detection_engine_signals(body)
        signals = {}
        for bucket in ret["aggregations"]["signals_per_rule"]["buckets"]:
            branch_count = get_rule_test_data(rules, bucket["key"])["branch_count"]
            signals[bucket["key"]] = (bucket["doc_count"], branch_count)
        return signals

    @staticmethod
    def get_idle_timeout(rules, signals, timeout, margin):
        """Tell how long the signals can stall before giving up.

        A rule emits at most `max_signals` alerts per execution. If it stopped
        exactly at a multiple of it with signals still missing, the rest comes
        with the next executions, one `interval` away, so stalling for less than
        that does not mean anything.
        """
        idle_timeout = timeout
        for rule in rules:
            if not rule["enabled"] or "interval" not in rule or "max_signals" not in rule:
                continue
            got, expected = signals.get(rule["id"], (0, 0))
            if 0 < got < expected and got % rule["max_signals"] == 0:
                idle_timeout = max(idle_timeout, parse_interval(rule["interval"]) + margin)
        return idle_timeout

    def wait_for_signals(self, rules, timeout=90, sleep=5, margin=60):
        if verbose:
            sys.stderr.write("\n  Waiting for signals generation: ")
            sys.stderr.flush()
        total_count = sum(rule[".test_private"]["branch_count"] for rule in rules if rule["enabled"])
        partial_count = 0
        partial_count_prev = 0
        partial_time = time.time()
        idle_timeout = timeout
        while (time.time() - partial_time) < idle_timeout:
            if verbose:
                sys.stderr.write(f"{total_count - partial_count} ")
                sys.stderr.flush()
            signals = self.get_signals_per_rule(rules)
            partial_count = sum(branch_count for branch_count, _ in signals.values())
            if partial_count != partial_count_prev:
                partial_count_prev = partial_count
                partial_time = time.time()
            idle_timeout = self.get_idle_timeout(rules, signals, timeout, margin)
            if total_count - partial_count > 0:
                time.sleep(sleep)
            else:
                break
        if verbose:
            sys.stderr.write(f"{total_count - partial_count} ")
            sys.stderr.flush()
        return signals

    @classmethod
    def query_cell(cls, query, docs, **kwargs):
        source = textwrap.dedent(query.strip())
        if docs:
            output = docs if isinstance(docs, str) else "[" + ",\n ".join(str(doc) for doc in docs) + "]"
        else:
            output = None
        return jupyter.Code(source, output, **kwargs)

    def report_rules(self, rules, rule_ids, title, *, docs_cell=True):
        prefix = "Geneve: "
        prefix_len = len(prefix)
        with self.nb.chapter(f"## {title} ({len(rule_ids)})") as cells:
            for rule in rules:
                if rule["id"] in rule_ids:
                    rule_name = rule["name"]
                    if rule_name.startswith(prefix):
                        rule_name = rule_name[prefix_len:]
                    descr = [
                        f"### {rule_name}",
                        "",
                        f"Branch count: {rule['.test_private']['branch_count']}  ",
                        f"Document count: {rule['.test_private']['doc_count']}  ",
                    ]
                    if isinstance(rule_ids, dict):
                        descr += [
                            f"Index: {rule['index'][0]}  ",
                            "Failure message(s):  ",
                        ] + [
                            ("  " + failure_message.replace(rule["id"], "<i>&lt;redacted&gt;</i>") + "  ")
                            for failure_message in rule_ids[rule["id"]]
                        ]
                    else:
                        descr.append(f'Index: {rule["index"][0]}')
                    cells.append(jupyter.Markdown("\n".join(descr)))
                    if self.multiplying_factor == 1:
                        cells.append(self.query_cell(rule["query"], None))

    def debug_rules(self, rules, rule_ids):
        lines = []
        for rule in rules:
            if rule["id"] in rule_ids:
                docs = self.check_docs(rule)
                t0 = None
                for doc in docs:
                    t0 = t0 or datetime.fromisoformat(docs[0]["@timestamp"])
                    t = datetime.fromisoformat(doc["@timestamp"])
                    doc["@timestamp"] = int((t - t0) / timedelta(milliseconds=1))
                lines.append("")
                lines.append("{:s}: {:s}".format(rule["id"], rule["name"]))
                lines.append(rule["query"].strip())
                lines.extend(json.dumps(doc, sort_keys=True) for doc in docs)
                if isinstance(rule_ids, dict):
                    lines.extend(rule_ids[rule["id"]].split("\n"))
        return "\n" + "\n".join(lines)

    def assertSignals(self, rules, rule_ids, msg, value=0):
        with self.subTest(msg):
            msg = None if verbose < 3 else self.debug_rules(rules, rule_ids)
            self.assertEqual(len(rule_ids), value, msg=msg)

    @staticmethod
    def forgive_max_signals(signals, successful, failed):
        """Do not fail rules that got all their signals despite max_signals.

        Reaching the maximum alert limit is only informational if the rule
        eventually delivered exactly the expected signals (the rest comes with
        later executions): whether its last execution looks failed is timing.
        """
        for rule_id, messages in list(failed.items()):
            if rule_id not in signals:
                continue
            got, expected = signals[rule_id]
            if got == expected and all("reached the maximum alert limit" in message for message in messages):
                del failed[rule_id]
                successful[rule_id] = None

    def check_signals(self, rules, pending):
        successful, failed = self.wait_for_rules(pending, len(rules))
        signals = self.wait_for_signals(rules)
        self.forgive_max_signals(signals, successful, failed)

        unsuccessful = set(signals) - set(successful)
        no_signals = set(successful) - set(signals)
        too_few_signals = {
            rule_id: [f"got {signals} signals, expected {expected}"]
            for rule_id, (signals, expected) in signals.items()
            if signals < expected
        }
        correct_signals = {rule_id for rule_id, (signals, expected) in signals.items() if signals == expected}
        too_many_signals = {
            rule_id: [f"got {signals} signals, expected {expected}"]
            for rule_id, (signals, expected) in signals.items()
            if signals > expected
        }

        rules = sorted(rules, key=lambda rule: rule["name"])

        self.report_rules(rules, failed, "Failed rules")
        self.report_rules(rules, unsuccessful, "Unsuccessful rules with signals")
        self.report_rules(rules, no_signals, "Rules with no signals")
        self.report_rules(rules, too_few_signals, "Rules with too few signals")
        self.report_rules(rules, too_many_signals, "Rules with too many signals")
        self.report_rules(rules, correct_signals, "Rules with the correct signals", docs_cell=False)

        self.assertSignals(rules, failed, "Failed rules", getattr(self, "ack_failed", 0))
        self.assertSignals(rules, unsuccessful, "Unsuccessful rules with signals", getattr(self, "ack_unsuccessful_with_signals", 0))
        self.assertSignals(rules, no_signals, "Rules with no signals", getattr(self, "ack_no_signals", 0))
        self.assertSignals(rules, too_few_signals, "Rules with too few signals", getattr(self, "ack_too_few_signals", 0))
        self.assertSignals(rules, too_many_signals, "Rules with too many signals", getattr(self, "ack_too_many_signals", 0))
