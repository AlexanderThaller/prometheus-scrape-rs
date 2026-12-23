#!/usr/bin/env python3
"""Run prometheus-scrape-rs and `prometheus --agent` against the same
misbehaving targets and compare what each sends via remote-write.

usage: agents.py AGENT_BINARY PROMETHEUS_BINARY [CASE_SUBSTRING]

Exits with 1 if a case differs that is not listed in EXPECTED. With
CASE_SUBSTRING, expected differences are shown in full too. Only the standard
library is needed. See differential/README.md.
"""

import collections
import gzip
import http.server
import json
import math
import os
import re
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib

INTERVAL_S = 1
SCRAPES = 8
TEXT = "text/plain; version=0.0.4; charset=utf-8"
OPENMETRICS = "application/openmetrics-text; version=1.0.0; charset=utf-8"


class Case:
    """One target. `steps` are the answers to its scrapes, the last repeating:
    a body, or a function of the request handler."""

    def __init__(self, name, *steps, content_type=TEXT, **job):
        self.name, self.steps, self.content_type, self.job = name, steps, content_type, job


def raw(status=200, headers=(), body=b"", length=True):
    def answer(handler):
        handler.send_response(status)
        for key, value in headers:
            handler.send_header(key, value)
        if length is not False:
            handler.send_header("Content-Length", str(len(body) if length is True else length))
        handler.end_headers()
        handler.wfile.write(body)
        if length is not True:
            handler.close_connection = True

    return answer


def encoded(encoding, body):
    return raw(headers=[("Content-Type", TEXT), ("Content-Encoding", encoding)], body=body)


def slow(handler):
    time.sleep(1.5)
    raw(body=b"m 1\n")(handler)


def relabel(**rule):
    return {"metric_relabel_configs": [rule]}


now_ms = int(time.time() * 1000)
CASES = [
    Case("plain", "m 1\n"),
    Case("empty body", ""),
    Case("only a comment", "# nothing\n"),
    Case("series vanishes", "a 1\nb 2\n", "a 1\nb 2\n", "a 1\n"),
    Case("series returns", "a 1\nb 2\n", "a 1\n", "a 1\nb 2\n"),
    Case("scrape fails once", "a 1\n", "a 1\n", raw(500), "a 1\n"),
    Case("scrape fails for good", "a 1\n", "a 1\n", raw(503)),
    Case("parse error later", "a 1\n", "a 1\n", "a 1\nb{ 2\n", "a 1\n"),
    Case("empty after data", "a 1\n", "a 1\n", ""),
    Case("duplicate series, same value", "a 1\na 1\nb 2\n"),
    Case("duplicate series, other value", "a 1\na 2\nb 2\n"),
    Case("duplicate after relabeling", 'a{x="1"} 1\na{x="2"} 2\n', **relabel(action="labeldrop", regex="x")),
    Case("duplicate label order", 'a{x="1",y="2"} 1\na{y="2",x="1"} 2\n'),
    Case("explicit timestamps", f"a 1 {now_ms}\nb 2\n"),
    Case("explicit timestamps ignored", f"a 1 {now_ms}\nb 2\n", honor_timestamps=False),
    Case("explicit timestamp vanishes", f"a 1 {now_ms}\nb 2\n", f"a 1 {now_ms + 1}\nb 2\n", "b 2\n"),
    Case("old timestamp", "a 1 1000\nb 2\n"),
    Case("future timestamp", f"a 1 {now_ms + 3_600_000}\nb 2\n"),
    Case("two timestamps, one series", f"a 1 {now_ms}\na 2 {now_ms + 1000}\n"),
    Case("NaN and infinities", "a NaN\nb +Inf\nc -Inf\nd -0\n"),
    Case("sample limit reached", "a 1\nb 2\nc 3\n", sample_limit=3),
    Case("sample limit exceeded", "a 1\nb 2\nc 3\n", sample_limit=2),
    Case("sample limit after drops", "a 1\nb 2\nc 3\n", sample_limit=2, **relabel(source_labels=["__name__"], regex="c", action="drop")),
    Case("sample limit exceeded later", "a 1\n", "a 1\n", "a 1\nb 2\nc 3\n", sample_limit=2),
    Case("body limit", "a 1\n" * 1 + "#" * 100 + "\n", body_size_limit="50B"),
    Case("body limit, gzip", encoded("gzip", gzip.compress(b"a 1\n#" + b"x" * 5000 + b"\n")), body_size_limit="1KB"),
    Case("target label conflict", 'a{job="x",instance="y"} 1\n'),
    Case("target label conflict, honored", 'a{job="x",instance="y"} 1\n', honor_labels=True),
    Case("empty label honored", 'a{job="",instance="y"} 1\n', honor_labels=True),
    Case("exported label conflict", 'a{job="x",exported_job="y"} 1\n'),
    Case("external label conflict", 'a{cluster="mine",replica="z"} 1\n'),
    Case("exposed report names", "up 5\nscrape_duration_seconds 7\na 1\n"),
    Case("exposed report names, honored", 'up{job="other"} 5\nup 6\na 1\n', honor_labels=True),
    Case("drop everything", "a 1\nb 2\n", **relabel(source_labels=["__name__"], regex=".*", action="drop")),
    Case("relabel removes name", "a 1\n", **relabel(regex="__name__", action="labeldrop")),
    Case("relabel sets name", "a 1\n", **relabel(target_label="__name__", replacement="z")),
    Case("relabel leaves __tmp", "a 1\n", **relabel(target_label="__tmp_x", replacement="z")),
    Case("relabel overwrites instance", "a 1\n", **relabel(target_label="instance", replacement="z")),
    Case("relabel empties instance", "a 1\n", **relabel(target_label="instance", replacement="")),
    Case("gzip", encoded("gzip", gzip.compress(b"a 1\n"))),
    Case("gzip, two members", encoded("gzip", gzip.compress(b"a 1\n") + gzip.compress(b"b 2\n"))),
    Case("gzip, truncated", encoded("gzip", gzip.compress(b"a 1\n")[:-6])),
    Case("gzip, trailing bytes", encoded("gzip", gzip.compress(b"a 1\n") + b"xx")),
    Case("gzip, trailing zeros", encoded("gzip", gzip.compress(b"a 1\n") + b"\0" * 8)),
    Case("gzip, empty", encoded("gzip", b"")),
    Case("gzip in capitals", encoded("GZIP", gzip.compress(b"a 1\n"))),
    Case("x-gzip", encoded("x-gzip", gzip.compress(b"a 1\n"))),
    Case("deflate", encoded("deflate", zlib.compress(b"a 1\n"))),
    Case("identity", encoded("identity", b"a 1\n")),
    Case("unknown encoding", encoded("br", b"a 1\n")),
    Case("no content type", raw(body=b"a 1\n")),
    Case("html content type", raw(headers=[("Content-Type", "text/html")], body=b"a 1\n")),
    Case("odd content type", raw(headers=[("Content-Type", "TEXT/plain ;charset")], body=b"a 1\n")),
    Case("204", raw(204, length=False)),
    Case("206", raw(206, headers=[("Content-Type", TEXT)], body=b"a 1\n")),
    Case("redirect", raw(302, headers=[("Location", "/case/plain")])),
    Case("redirect loop", raw(302, headers=[("Location", "?again")])),
    Case("short body", raw(headers=[("Content-Type", TEXT)], body=b"a 1\n", length=50)),
    Case("no length, closed", raw(headers=[("Content-Type", TEXT)], body=b"a 1\n", length=False)),
    Case("timeout", slow, scrape_timeout="1s"),
    Case("raw newline in value", 'a{x="1\n2"} 1\nb 2\n'),
    Case("invalid UTF-8 comment", raw(headers=[("Content-Type", TEXT)], body=b"# caf\xe9\na 1\n")),
    Case("invalid UTF-8 value", raw(headers=[("Content-Type", TEXT)], body=b'a{x="\xe9"} 1\n')),
    Case("byte order mark", "\ufeffa 1\n"),
    Case("CRLF", "a 1\r\nb 2\r\n"),
    Case("missing last newline", "a 1\nb 2"),
    Case("quoted names", '{"a.b","c.d"="e"} 1\n'),
    Case("openmetrics", "# TYPE a counter\na_total 1 # {t=\"x\"} 1\na_created 5\n# EOF\n", content_type=OPENMETRICS),
    Case("openmetrics without EOF", "a 1\n", content_type=OPENMETRICS),
    Case("openmetrics timestamps", f"a 1 {now_ms / 1000}\n# EOF\n", content_type=OPENMETRICS),
    Case("histogram le forms", '# TYPE h histogram\nh_bucket{le="1"} 1\nh_bucket{le="+Inf"} 2\nh_sum 3\nh_count 2\n'),
    Case("params", "a 1\n", params={"x": ["1", "2 3"], "y": [""]}),
    Case("long label value", 'a{x="' + "v" * 70_000 + '"} 1\n'),
    Case("many labels", "a{" + ",".join(f'l{i}="{i}"' for i in range(300)) + "} 1\n"),
    Case("legacy names", '{"a.b"} 1\n', metric_name_validation_scheme="legacy", metric_name_escaping_scheme="underscores"),
]

# Cases where the two are known to differ, and why that is accepted. Any other
# difference fails the run.
LENIENT = "a missing or unknown Content-Type is read as Prometheus text"
OLD = "Prometheus' WAL watcher skips samples older than its own start"
DUPLICATE = "the first of several samples for one series and time is sent, Prometheus' agent sends all"
FAILED = "a failed scrape reports no samples and marks every series stale, Prometheus counts up to the error"
EXPECTED = {
    "parse error later": FAILED,
    "sample limit exceeded": FAILED,
    "sample limit exceeded later": FAILED,
    "openmetrics without EOF": FAILED,
    "duplicate after relabeling": DUPLICATE,
    "duplicate label order": DUPLICATE,
    "exposed report names": DUPLICATE,
    "exposed report names, honored": DUPLICATE,
    "explicit timestamps": OLD,
    "explicit timestamp vanishes": OLD,
    "old timestamp": OLD,
    "two timestamps, one series": OLD,
    "openmetrics timestamps": OLD,
    "gzip in capitals": "Content-Encoding is matched without regard to case",
    "no content type": LENIENT,
    "html content type": LENIENT,
    "odd content type": LENIENT,
    "CRLF": "CRLF line endings are accepted",
    "many labels": "series are limited to 128 labels",
}

requests = collections.defaultdict(list)


def make_handler(agent, received):
    cases = {f"/case/{i}": case for i, case in enumerate(CASES)}
    counts = collections.Counter()
    lock = threading.Lock()

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            for series in fields(snappy(body)).get(1, []):
                labels, samples = {}, []
                series = fields(series)
                for label in series.get(1, []):
                    label = fields(label)
                    name = label.get(1, [b""])[0].decode()
                    if name in labels:
                        labels["DUPLICATE " + name] = label.get(2, [b""])[0].decode()
                    labels[name] = label.get(2, [b""])[0].decode()
                for sample in series.get(2, []):
                    sample = fields(sample)
                    value = struct.unpack("<d", sample.get(1, [bytes(8)])[0])
                    samples.append((sample.get(2, [0])[0], value[0], sample.get(1, [bytes(8)])[0]))
                with lock:
                    received.append((labels, samples))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            path, _, query = self.path.partition("?")
            if path == "/case/plain":
                return raw(headers=[("Content-Type", TEXT)], body=b"redirected 1\n")(self)
            case = cases[path]
            with lock:
                step = counts[path]
                counts[path] += 1
                if step == 0:
                    requests[case.name].append((agent, query, sorted((k.lower(), v) for k, v in self.headers.items())))
            answer = case.steps[min(step, len(case.steps) - 1)]
            if isinstance(answer, str):
                answer = raw(headers=[("Content-Type", case.content_type)], body=answer.encode())
            try:
                answer(self)
            except OSError:
                pass

    return Handler


def varint(data, at):
    value = shift = 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            return value, at


def fields(data):
    out, at = collections.defaultdict(list), 0
    while at < len(data):
        key, at = varint(data, at)
        if key & 7 == 0:
            value, at = varint(data, at)
            value = value - (1 << 64) if value >> 63 else value
        elif key & 7 == 1:
            value, at = data[at : at + 8], at + 8
        elif key & 7 == 2:
            size, at = varint(data, at)
            value, at = data[at : at + size], at + size
        else:
            value, at = data[at : at + 4], at + 4
        out[key >> 3].append(value)
    return out


def snappy(data):
    size, at = varint(data, 0)
    out = bytearray()
    while at < len(data):
        tag = data[at]
        at += 1
        if tag & 3 == 0:
            length = tag >> 2
            if length >= 60:
                extra = length - 59
                length = int.from_bytes(data[at : at + extra], "little")
                at += extra
            out += data[at : at + length + 1]
            at += length + 1
            continue
        if tag & 3 == 1:
            length, offset = (tag >> 2 & 7) + 4, (tag >> 5) << 8 | data[at]
            at += 1
        else:
            width = 2 if tag & 3 == 2 else 4
            length, offset = (tag >> 2) + 1, int.from_bytes(data[at : at + width], "little")
            at += width
        for _ in range(length):
            out.append(out[-offset])
    assert len(out) == size
    return bytes(out)


def config(port):
    jobs = []
    for i, case in enumerate(CASES):
        jobs.append({
            "job_name": f"case {i}",
            "metrics_path": f"/case/{i}",
            "static_configs": [{"targets": [f"127.0.0.1:{port}"], "labels": {"case": str(i)}}],
            "relabel_configs": [{"target_label": "instance", "replacement": "target"}],
            **case.job,
        })
    return json.dumps({
        "global": {
            "scrape_interval": f"{INTERVAL_S}s",
            "scrape_timeout": "1s",
            "external_labels": {"cluster": "c1", "replica": "r1"},
        },
        "scrape_configs": jobs,
        "remote_write": [{"url": f"http://127.0.0.1:{port}/write", "queue_config": {"batch_send_deadline": "200ms"}}],
    }, indent=1)


def run(agent, command):
    received = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(agent, received))
    server.daemon_threads = True
    server.handle_error = lambda *_: None
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "prometheus.yml")
        with open(path, "w") as file:
            file.write(config(server.server_port))
        log_path = os.path.join(tempfile.gettempdir(), f"differential-{agent}.log")
        with open(log_path, "w") as log:
            process = subprocess.Popen([*command(tmp), f"--config.file={path}"], stdout=log, stderr=log)
            time.sleep(SCRAPES * INTERVAL_S + 2)
            if process.poll() is not None:
                sys.exit(f"{agent} exited early, see {log_path}")
            process.terminate()
            process.wait(20)
    server.shutdown()
    return received


STALE = struct.pack("<Q", 0x7FF0000000000002)
VOLATILE = {"scrape_duration_seconds"}


def summarize(received):
    """Per case: series -> the sequence of distinct consecutive values."""
    cases = collections.defaultdict(dict)
    samples = collections.defaultdict(list)
    for labels, points in received:
        case = labels.get("case")
        if case is not None:
            shown = {k: v if len(v) < 60 else f"{v[:20]}... ({len(v)})" for k, v in labels.items() if k != "case"}
            shown["job"] = shown.get("job", "").replace(f"case {case}", "JOB")
            samples[int(case), json.dumps(shown, sort_keys=True, ensure_ascii=False)].extend(points)
    for (case, series), points in samples.items():
        own = [ts for ts, _, _ in points if abs(ts - now_ms) < 3 or ts < 10_000 or ts > now_ms + 1_800_000]
        values = []
        for ts, value, bits in sorted(points, key=lambda p: p[0]):
            text = "STALE" if bits == STALE else "NaN" if math.isnan(value) else repr(value)
            if ts in own:
                text += f"@{ts - now_ms if ts > 10_000 else ts}"
            if json.loads(series).get("__name__") in VOLATILE and text != "STALE" and "e" not in text and value < 5:
                text = "t"
            if not values or values[-1] != text:
                values.append(text)
        cases[case][series] = " ".join(values)
    return cases


def main():
    agent, prometheus = sys.argv[1:3]
    if len(sys.argv) > 3:
        CASES[:] = [c for c in CASES if sys.argv[3] in c.name]
    results = {}

    def go(name, command):
        results[name] = summarize(run(name, command))

    threads = [
        threading.Thread(target=go, args=("ours", lambda _: [agent, "--staleness.enable-tracking", "--web.listen-address=127.0.0.1:0"])),
        threading.Thread(target=go, args=("prom", lambda tmp: [prometheus, "--agent", f"--storage.agent.path={tmp}/data", "--web.listen-address=127.0.0.1:0"])),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    unexpected = 0
    for i, case in enumerate(CASES):
        ours, prom = results["ours"].get(i, {}), results["prom"].get(i, {})
        asked = {a: (q, [(k, re.sub(r"q=[\d.]+", "q", v)) for k, v in hs if k not in ("host", "user-agent")]) for a, q, hs in requests[case.name]}
        same_request = asked.get("ours") == asked.get("prom")
        reason = EXPECTED.get(case.name)
        if ours == prom and same_request:
            if reason:
                print(f"=== {case.name}: no longer differs, remove it from EXPECTED")
            continue
        if reason and same_request:
            print(f"=== {case.name}: as expected, {reason}")
            if len(sys.argv) <= 3:
                continue
        else:
            unexpected += 1
            print(f"=== {case.name}: UNEXPECTED")
        for series in sorted(ours.keys() | prom.keys()):
            if ours.get(series) != prom.get(series):
                print(f"  {series}\n    ours: {ours.get(series)}\n    prom: {prom.get(series)}")
        if not same_request:
            print(f"  request ours: {asked.get('ours')}\n  request prom: {asked.get('prom')}")
    print(f"{len(CASES)} cases, {unexpected} unexpected differences")
    return unexpected > 0


if __name__ == "__main__":
    sys.exit(main())
