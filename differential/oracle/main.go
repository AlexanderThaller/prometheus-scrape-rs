// Oracle answers what Prometheus itself does with an input. The differential
// tester (../src/main.rs) sends cases on stdin and compares the answers with
// prometheus-scrape-rs.
//
// Request:  u32 (big endian) length, then an op byte and its payload.
// Response: u32 length, then text: one line per result, or `ERR <message>`.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"sort"
	"strings"

	"github.com/prometheus/common/model"
	"github.com/prometheus/prometheus/config"
	"github.com/prometheus/prometheus/model/histogram"
	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/model/relabel"
	"github.com/prometheus/prometheus/model/textparse"
)

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func renderLabels(l labels.Labels) string {
	var parts []string
	l.Range(func(l labels.Label) {
		if l.Value != "" {
			parts = append(parts, quote(l.Name)+"="+quote(l.Value))
		}
	})
	sort.Strings(parts)
	return "{" + strings.Join(parts, ",") + "}"
}

func renderFloat(v float64) string {
	if math.IsNaN(v) {
		return "NaN"
	}
	return fmt.Sprintf("%016x", math.Float64bits(v))
}

func renderFloats(vs []float64) string {
	parts := make([]string, len(vs))
	for i, v := range vs {
		parts[i] = renderFloat(v)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func renderInts(vs []int64) string {
	parts := make([]string, len(vs))
	for i, v := range vs {
		parts[i] = fmt.Sprint(v)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func renderSpans(spans []histogram.Span) string {
	parts := make([]string, len(spans))
	for i, s := range spans {
		parts[i] = fmt.Sprintf("%d:%d", s.Offset, s.Length)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func renderHistogram(h *histogram.Histogram, fh *histogram.FloatHistogram) string {
	if h != nil {
		return fmt.Sprintf("int schema=%d count=%d sum=%s zt=%s zc=%d hint=%d ps=%s p=%s ns=%s n=%s",
			h.Schema, h.Count, renderFloat(h.Sum), renderFloat(h.ZeroThreshold), h.ZeroCount, h.CounterResetHint,
			renderSpans(h.PositiveSpans), renderInts(h.PositiveBuckets), renderSpans(h.NegativeSpans), renderInts(h.NegativeBuckets))
	}
	return fmt.Sprintf("float schema=%d count=%s sum=%s zt=%s zc=%s hint=%d ps=%s p=%s ns=%s n=%s",
		fh.Schema, renderFloat(fh.Count), renderFloat(fh.Sum), renderFloat(fh.ZeroThreshold), renderFloat(fh.ZeroCount), fh.CounterResetHint,
		renderSpans(fh.PositiveSpans), renderFloats(fh.PositiveBuckets), renderSpans(fh.NegativeSpans), renderFloats(fh.NegativeBuckets))
}

// parse mirrors the parts of scrapeLoopAppender.append that decide which
// samples a body yields, without target labels, relabeling and limits.
func parse(body []byte, contentType string, opts textparse.ParserOptions) (string, error) {
	if len(body) == 0 {
		return "", nil
	}
	p, err := textparse.New(body, contentType, labels.NewSymbolTable(), opts)
	if p == nil {
		return "", err
	}
	var out strings.Builder
	for {
		et, err := p.Next()
		if errors.Is(err, io.EOF) {
			return out.String(), nil
		}
		if err != nil {
			return "", err
		}
		var (
			ts    *int64
			value string
		)
		switch et {
		case textparse.EntryType, textparse.EntryHelp, textparse.EntryUnit, textparse.EntryComment:
			continue
		case textparse.EntryHistogram:
			var h *histogram.Histogram
			var fh *histogram.FloatHistogram
			_, ts, h, fh = p.Histogram()
			switch {
			case h != nil:
				err = h.Validate()
			case fh != nil:
				err = fh.Validate()
			default:
				err = errors.New("parser returned nil histogram")
			}
			if err != nil {
				return "", err
			}
			value = renderHistogram(h, fh)
		default:
			var v float64
			_, ts, v = p.Series()
			value = renderFloat(v)
		}
		var lset labels.Labels
		p.Labels(&lset)
		// Prometheus notices duplicates when it stores the series, unless one
		// of them is empty; such input is garbage either way.
		if name, dup := lset.HasDuplicateLabelNames(); dup {
			return "", fmt.Errorf("duplicate label %q", name)
		}
		// The scrape loop rebuilds the labels, which removes empty values.
		lset = labels.NewBuilder(lset).Labels()
		if lset.IsEmpty() {
			continue
		}
		if !lset.Has(model.MetricNameLabel) {
			return "", errors.New("missing metric name")
		}
		if !lset.IsValid(model.UTF8Validation) {
			return "", errors.New("invalid metric name or label names")
		}
		stamp := "-"
		if ts != nil {
			stamp = fmt.Sprint(*ts)
		}
		fmt.Fprintf(&out, "%s %s %s\n", renderLabels(lset), stamp, value)
	}
}

type relabelCase struct {
	Config string              `json:"config"`
	Sets   []map[string]string `json:"sets"`
}

func loadConfig(yaml string) (*config.Config, error) {
	return config.Load(yaml, slog.New(slog.DiscardHandler))
}

func handle(req []byte) (string, error) {
	op, payload := req[0], req[1:]
	switch op {
	case 'T':
		return parse(payload, "text/plain", textparse.ParserOptions{})
	case 'O':
		return parse(payload, "application/openmetrics-text", textparse.ParserOptions{})
	case 'P', 'N', 'K':
		return parse(payload, "application/vnd.google.protobuf", textparse.ParserOptions{
			IgnoreNativeHistograms:                  op == 'P',
			KeepClassicOnClassicAndNativeHistograms: op == 'K',
		})
	case 'C':
		_, err := loadConfig(string(payload))
		return "", err
	case 'R':
		var c relabelCase
		if err := json.Unmarshal(payload, &c); err != nil {
			panic(err)
		}
		cfg, err := loadConfig(c.Config)
		if err != nil {
			return "", err
		}
		var out strings.Builder
		for _, set := range c.Sets {
			lb := labels.NewBuilder(labels.FromMap(set))
			if relabel.ProcessBuilder(lb, cfg.ScrapeConfigs[0].MetricRelabelConfigs...) {
				out.WriteString(renderLabels(lb.Labels()) + "\n")
			} else {
				out.WriteString("dropped\n")
			}
		}
		return out.String(), nil
	}
	panic("unknown op")
}

func main() {
	in, out := bufio.NewReaderSize(os.Stdin, 1<<20), bufio.NewWriterSize(os.Stdout, 1<<20)
	var size [4]byte
	for {
		if _, err := io.ReadFull(in, size[:]); err != nil {
			return
		}
		req := make([]byte, binary.BigEndian.Uint32(size[:]))
		if _, err := io.ReadFull(in, req); err != nil {
			panic(err)
		}
		resp := func() (resp string) {
			defer func() {
				if r := recover(); r != nil {
					resp = fmt.Sprintf("PANIC %v", r)
				}
			}()
			text, err := handle(req)
			if err != nil {
				return "ERR " + err.Error()
			}
			return text
		}()
		binary.BigEndian.PutUint32(size[:], uint32(len(resp)))
		out.Write(size[:])
		out.WriteString(resp)
		if in.Buffered() == 0 {
			out.Flush()
		}
	}
}
